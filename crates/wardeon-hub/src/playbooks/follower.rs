// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The task that does what the playbooks say. It sleeps until an alert opens
//! that one of them follows.

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use kinetio::sync::mpsc;
use wardeon_core::{Event, Limits, Severity, ecs, source};

use super::{Entry, Playbooks, Scope, Seen};
use crate::accounts::Failed;
use crate::actions::{Asked, Followed, how_long, what};
use crate::actions_api::{RESPONSE, tell};
use crate::ingest::Ingest;
use crate::proto::wardeon::v1::{Action, ActionState, StartActionRequest};
use crate::state::now;

/// How often it is said at most that a playbook reached its limit.
const SAID: i64 = 3_600_000_000_000;

pub struct Follower {
    playbooks: Arc<Playbooks>,
    seen: mpsc::Receiver<Seen>,
    ingest: Ingest,
}

/// Why a playbook did nothing.
enum Not {
    /// There is nothing to do.
    Needed,
    /// It is told to leave what the alert is about alone.
    Meant(String),
    /// It could not be done.
    Done(String),
    /// It asked for as much within an hour as it may.
    Enough,
}

impl Follower {
    pub fn new(seen: mpsc::Receiver<Seen>, ingest: Ingest) -> Follower {
        Follower {
            playbooks: Arc::clone(&ingest.playbooks),
            seen,
            ingest,
        }
    }

    /// Works until the hub stops.
    pub async fn run(mut self) {
        while let Some(seen) = self.seen.recv().await {
            for e in self.playbooks.of(&seen.rule) {
                self.follow(&e, &seen).await;
            }
            let missed = self.playbooks.missed.swap(0, Relaxed);
            if missed > 0 {
                let text = format!(
                    "Playbooks did nothing about {missed} alert(s), which came faster than they \
                     are followed"
                );
                self.note(Severity::Medium, "playbook-limit", "", "", &text)
                    .await;
            }
        }
    }

    async fn follow(&self, e: &Arc<Entry>, seen: &Seen) {
        let (name, id, at) = (&e.p.name, e.p.id, now());
        match self.ask(e, seen, at).await {
            Ok(actions) => {
                self.ran(id, at);
                for a in &actions {
                    let (action, waits) = if a.state == ActionState::Waiting {
                        ("response-waits", "; an administrator has to agree")
                    } else {
                        ("response-asked", "")
                    };
                    let text = format!(
                        "the playbook {name:?} asked to {}{}: {}{waits}",
                        what(a),
                        how_long(a),
                        a.reason
                    );
                    self.note(Severity::Info, action, &a.host, name, &text)
                        .await;
                }
            }
            Err(Not::Needed) => {}
            Err(Not::Meant(why)) => self.left(name, seen, &why).await,
            Err(Not::Done(why)) => {
                self.failed(id, at, &why, false);
                self.left(name, seen, &why).await;
            }
            Err(Not::Enough) => {
                let most = e.p.most_per_hour;
                let why = format!(
                    "it asked for something about {most} alert(s) within an hour, its limit"
                );
                if self.failed(id, at, &why, true) {
                    let text = format!(
                        "The playbook {name:?} does nothing for now: {why}. The latest alert it \
                         left is {:?}",
                        seen.title
                    );
                    self.note(Severity::Medium, "playbook-limit", "", name, &text)
                        .await;
                }
            }
        }
    }

    /// Notes that playbook `name` left `seen` alone.
    async fn left(&self, name: &str, seen: &Seen, why: &str) {
        let text = format!(
            "the playbook {name:?} did nothing about the alert {:?}: {why}",
            seen.title
        );
        self.note(Severity::Low, "playbook-not-done", &seen.host, name, &text)
            .await;
    }

    fn ran(&self, id: u64, at: i64) {
        let mut all = self.playbooks.doing();
        let d = all.entry(id).or_default();
        (d.runs, d.last) = (d.runs + 1, at);
        d.problem.clear();
        d.problem_at = 0;
    }

    /// Remembers why playbook `id` did nothing. If that is its `limit`, says
    /// whether it is time to tell somebody.
    fn failed(&self, id: u64, at: i64, why: &str, limit: bool) -> bool {
        let mut all = self.playbooks.doing();
        let d = all.entry(id).or_default();
        why.clone_into(&mut d.problem);
        d.problem_at = at;
        let new = limit && at.saturating_sub(d.limit_told) >= SAID;
        if new {
            d.limit_told = at;
        }
        new
    }

    /// Asks the hosts for what `e` says about `seen`.
    async fn ask(&self, e: &Arc<Entry>, seen: &Seen, at: i64) -> Result<Vec<Action>, Not> {
        if seen.is_late(at) {
            return Err(Not::Done("it happened more than an hour ago".into()));
        }
        let is_here = |a| self.ingest.comes_from(a);
        let target = seen.target(&e.p, is_here).map_err(|l| {
            if l.is_kept {
                Not::Meant(l.why)
            } else {
                Not::Done(l.why)
            }
        })?;
        let shared = Arc::clone(&self.ingest.shared);
        let hosts = match e.p.scope {
            Scope::EveryHost => {
                let all = shared.actions.desk.responders().into_iter();
                let mut all: Vec<_> = all.filter(|r| r.able.contains(&e.p.kind)).collect();
                // Should there be more than one may ask, those that are there.
                all.sort_by_key(|r| !r.online);
                all.truncate(crate::actions::MAX_HOSTS);
                all.into_iter().map(|r| r.host).collect()
            }
            _ => vec![seen.host.clone()],
        };
        if hosts.is_empty() {
            return Err(Not::Done("no host lets the hub do that".into()));
        }
        let req = StartActionRequest {
            hosts,
            kind: e.p.kind,
            target,
            minutes: e.p.minutes,
            reason: seen.title.chars().take(200).collect(),
            alert_id: seen.alert,
            ..StartActionRequest::default()
        };
        let e = Arc::clone(e);
        let done = kinetio::spawn_blocking(move || {
            let asked = Asked::by_playbook(&req, &e.p).map_err(Failed::Asked)?;
            shared.actions.follow(&asked, at)
        });
        let (done, news) = done.await.map_err(|f| {
            Not::Done(match f {
                Failed::Asked(why) => why,
                Failed::File(e) => format!("the hub cannot write it down: {e}"),
            })
        })?;
        tell(&self.ingest, news).await;
        match done {
            Followed::Asked(new) => Ok(new),
            Followed::Stands => Err(Not::Needed),
            Followed::Nowhere => Err(Not::Done(format!(
                "{} does not let the hub do that",
                seen.host
            ))),
            Followed::Against(who) => Err(Not::Done(format!(
                "{who} undid the same within the last day, or did not agree to it"
            ))),
            Followed::Enough => Err(Not::Enough),
        }
    }

    async fn note(&self, severity: Severity, action: &str, host: &str, name: &str, text: &str) {
        let mut e = Event::new(now(), source::HUB, Limits::DEFAULT);
        e.set_severity(severity);
        e.set_message(text);
        e.push_field("event.category", RESPONSE);
        e.push_field(ecs::EVENT_ACTION, action);
        for (field, value) in [("wardeon.playbook", name), (ecs::HOST_NAME, host)] {
            if !value.is_empty() {
                e.push_field(field, value);
            }
        }
        self.ingest.note(&e).await;
    }
}
