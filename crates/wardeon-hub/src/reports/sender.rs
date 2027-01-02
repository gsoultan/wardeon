// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The task that sends reports when they are due. With none it sleeps.

use std::sync::Arc;
use std::time::Duration;

use kinetio::sync::mpsc;
use wardeon_core::{Event, Limits, Severity, ecs, source};

use super::{Next, Reports, Times, edition};
use crate::ingest::Ingest;
use crate::notify::Untaken as Failed;
use crate::proto::wardeon::v1::Report;
use crate::state::now;

/// The longest the task sleeps while a report waits for its time: the clock
/// may be set meanwhile.
const LOOK: Duration = Duration::from_secs(3600);

/// The task.
pub struct Sender {
    woken: mpsc::Receiver<()>,
    ingest: Ingest,
}

impl Sender {
    pub fn new(woken: mpsc::Receiver<()>, ingest: Ingest) -> Sender {
        Sender { woken, ingest }
    }

    /// Works until the hub stops.
    pub async fn run(mut self) {
        loop {
            let at = now();
            let woken = match self.ingest.reports.next(at) {
                Next::Send(r, due) => {
                    self.send(&r, due).await;
                    continue;
                }
                Next::Nothing => self.woken.recv().await,
                Next::At(next) => {
                    let left = u64::try_from(next.saturating_sub(at)).unwrap_or(0);
                    // Not a moment before it is due.
                    let left = Duration::from_nanos(left.saturating_add(1_000_000)).min(LOOK);
                    let woken = kinetio::time::timeout(left, self.woken.recv()).await;
                    woken.unwrap_or(Some(()))
                }
            };
            if woken.is_none() {
                return;
            }
        }
    }

    /// Sends what was due at `due`, and remembers what came of it.
    async fn send(&self, r: &Report, due: i64) {
        let sent = send(&self.ingest, r, Times::of(r).since(due), due).await;
        let reports = Arc::clone(&self.ingest.reports);
        let (severity, action, text) = match sent {
            Ok(but) => {
                let id = r.id;
                let taken = move || reports.taken(id, due, but, now());
                match kinetio::spawn_blocking(taken).await {
                    Ok(true) => {}
                    Ok(false) => return,
                    Err(e) => {
                        eprintln!("wardeon-hub: cannot remember that a report was sent: {e}");
                        return;
                    }
                }
                let text = format!("The report {:?} is sent again", r.name);
                (Severity::Info, "report-working", text)
            }
            Err(f) => {
                let wait = f.wait.map_or(0, |w| w.as_nanos());
                let wait = i64::try_from(wait).unwrap_or(i64::MAX);
                let text = format!("The report {:?} cannot be sent: {}", r.name, f.why);
                if !reports.failed(r, f.why, wait, now()) {
                    return;
                }
                (Severity::Medium, "report-failing", text)
            }
        };
        let mut e = Event::new(now(), source::HUB, Limits::DEFAULT);
        e.set_severity(severity);
        e.set_message(&text);
        e.push_field("event.category", "process");
        e.push_field(ecs::EVENT_ACTION, action);
        e.push_field("wardeon.report", &r.name);
        self.ingest.note(&e).await;
    }
}

/// Counts what the dashboard of `r` shows of the time from `since` until
/// `until`, and sends it. Gives what the server said though it took it.
///
/// # Errors
/// If it was not taken.
async fn send(ingest: &Ingest, r: &Report, since: i64, until: i64) -> Result<String, Failed> {
    let dashboard = ingest.shared.dashboards.get(&r.dashboard_id);
    let dashboard = dashboard.ok_or_else(|| Failed::new(NO_DASHBOARD))?;
    match ingest.notices.get(r.channel_id) {
        None => return Err(Failed::new(NO_CHANNEL)),
        Some(c) if !c.enabled => return Err(Failed::new(CHANNEL_OFF)),
        // Asked for again once all is counted: it may change meanwhile.
        Some(_) => {}
    }
    let e = edition::make(&ingest.shared, r, &dashboard, since, until).await;
    let (notices, channel) = (Arc::clone(&ingest.notices), r.channel_id);
    kinetio::spawn_blocking(move || notices.report(channel, &e)).await
}

pub const NO_DASHBOARD: &str = "its dashboard is gone; choose another one";
pub const NO_CHANNEL: &str = "its channel is gone; choose another one";
pub const CHANNEL_OFF: &str = "its channel is off";

impl Reports {
    /// Sends the report `r` of the time up to now, and waits for it to be
    /// taken.
    ///
    /// # Errors
    /// If it is not.
    pub async fn send_now(self: &Arc<Self>, ingest: &Ingest, r: &Report) -> Result<(), String> {
        let until = now();
        let since = Times::of(r).since(until);
        let but = send(ingest, r, since, until).await.map_err(|f| f.why)?;
        let (reports, id) = (Arc::clone(self), r.id);
        let taken = move || reports.sent(id, now());
        if let Err(e) = kinetio::spawn_blocking(taken).await {
            eprintln!("wardeon-hub: cannot remember that a report was sent: {e}");
        }
        if but.is_empty() {
            return Ok(());
        }
        Err(format!("it was sent, but {but}"))
    }
}
