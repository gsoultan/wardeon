// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Sends the inventory to the hub, beside the events and never in their way:
//! this host is looked at on another thread, and what is sent waits for
//! nobody but the hub.

use std::hash::{BuildHasher as _, Hasher as _, RandomState};
use std::time::{Duration, Instant};

use kinetio::sync::mpsc::Receiver;
use kinetio_http::grpc::{Channel, Code, Status};
use kinetio_http::protobuf::Message;

use super::{Found, Host, Look};
use crate::say;

/// From one look at what may have changed to the next.
const LOOK: Duration = Duration::from_secs(60);
/// From one look at everything to the next.
const ALL: Duration = Duration::from_secs(60 * 60);
/// The least time from one to the next, however often the hub asks.
const REST: Duration = Duration::from_secs(10);
/// How long one part may take to arrive, over a slow line.
const ARRIVES: Duration = Duration::from_secs(60);

const REPORT: &str = "/wardeon.v1.InventoryService/ReportInventory";

#[derive(Message, Default)]
struct ReportInventoryRequest {
    #[proto(1)]
    sender: String,
    #[proto(2)]
    part: u32,
    #[proto(3)]
    inventory: Vec<u8>,
}

#[derive(Message, Default)]
struct ReportInventoryResponse {}

/// What came of sending a part.
enum Sent {
    /// The hub has it, or will never take it.
    Done,
    /// It can be sent again later.
    Later(Found),
    /// The hub is an older one, which keeps no inventory.
    Never,
}

/// Tells the hub at the other end of `channel` what is on `host`, which is
/// called `sender` there and whose files are watched if `integrity` says so, for
/// as long as it runs. The hub asks for all of it through `asked`.
pub async fn run(
    channel: Channel,
    sender: String,
    host: Host,
    integrity: bool,
    mut asked: Receiver<()>,
) {
    let to = Hub {
        channel: channel.with_timeout(ARRIVES).send_gzip(true),
        sender,
    };
    let mut look = Look::new(host, integrity);
    let mut all = true;
    let mut all_at = Instant::now();
    // What could not be sent. Until it can be there is no reason to look.
    let mut late: Option<Found> = None;
    let mut failing = false;
    loop {
        let begun = Instant::now();
        let mut found = Vec::new();
        if let Some(f) = late.take() {
            found.push(f);
            // And then all the others that were not sent.
            all = true;
        } else {
            if all {
                all_at = begun + ALL;
            }
            let looked = kinetio::spawn_blocking(move || {
                look.look(all, |f| found.push(f));
                (look, found)
            });
            (look, found) = looked.await;
            all = false;
        }
        for f in found {
            match to.tell(f, &mut look, &mut failing).await {
                Sent::Done => {}
                Sent::Later(f) => {
                    late = Some(f);
                    break;
                }
                Sent::Never => {
                    // A newer one asks.
                    if asked.recv().await.is_none() {
                        return;
                    }
                    look.forget();
                    all = true;
                    break;
                }
            }
        }
        let next = if late.is_some() {
            Instant::now() + REST + some(LOOK)
        } else if all {
            Instant::now() + REST
        } else {
            begun + LOOK
        };
        // Whoever asked while it was sent has it. If not, the hub asks again.
        while matches!(asked.try_recv(), Ok(Some(()))) {}
        kinetio::time::sleep(REST).await;
        kinetio::select! {
            a = asked.recv() => {
                if a.is_none() {
                    return;
                }
                look.forget();
                all = true;
            },
            () = kinetio::time::sleep_until(next) => {},
        }
        all |= Instant::now() >= all_at;
    }
}

/// Some time below `most`, so that a thousand agents that found the hub away
/// do not all come back at once.
fn some(most: Duration) -> Duration {
    let any = RandomState::new().build_hasher().finish();
    most.mul_f64(f64::from(any as u8) / 256.0)
}

struct Hub {
    channel: Channel,
    sender: String,
}

impl Hub {
    /// Sends `found`. Says what is wrong the first time, unless the hub is
    /// only away, which whoever sends the events says.
    async fn tell(&self, mut found: Found, look: &mut Look, failing: &mut bool) -> Sent {
        let request = ReportInventoryRequest {
            sender: self.sender.clone(),
            part: found.part as u32,
            inventory: std::mem::take(&mut found.bytes),
        };
        let sent: Result<ReportInventoryResponse, Status> =
            self.channel.unary(REPORT, &request).await;
        let Err(e) = sent else {
            look.took(&found);
            *failing = false;
            return Sent::Done;
        };
        let away = matches!(e.code(), Code::Unavailable | Code::DeadlineExceeded);
        let first = !away && !std::mem::replace(failing, true);
        let (what, why) = (found.part.word(), e.message());
        match e.code() {
            Code::Unimplemented => {
                if first {
                    say!("the hub is an older version, which keeps no inventory of this host");
                }
                Sent::Never
            }
            // It would say the same the next time.
            Code::InvalidArgument => {
                say!("the hub does not take the {what} of this host: {why}");
                look.took(&found);
                Sent::Done
            }
            _ => {
                if first {
                    say!("the hub did not take the {what} of this host: {why}; trying again");
                }
                found.bytes = request.inventory;
                Sent::Later(found)
            }
        }
    }
}
