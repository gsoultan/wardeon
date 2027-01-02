// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The task that decides when a message goes. With no channel, or nothing
//! new, it sleeps.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

use kinetio::sync::mpsc;
use talus::Talus;
use wardeon_core::{Event, Limits, Severity, ecs, source};

use super::Notices;
use super::channel::{Channel, To};
use super::pace::Pace;
use super::{message, post};
use crate::accounts::replace;
use crate::alerts::{self, News, Pick, id_at, rank};
use crate::ingest::Ingest;
use crate::state::{Shared, now};

/// How many alerts a program is sent before the hub makes a note of how far
/// it came.
const IN_A_TURN: usize = 100;
/// How often in a row a channel fails until that is an alert itself, about
/// four minutes after the first time.
const TOO_OFTEN: u32 = 4;

/// Why the task wakes up.
pub enum Wake {
    /// Something opened or was changed.
    Look,
    Done(Box<Turn>),
}

/// What came of sending what was new.
pub struct Turn {
    id: u64,
    number: u64,
    /// How the channel was when it was asked, and what waited.
    stamp: u64,
    waited: Waiting,
    /// The last alert that was told; 0 for none.
    last: u64,
    /// The most severe of them, as a number.
    worst: i32,
    but: String,
    failed: Option<post::Failed>,
    more: bool,
}

/// Since when something waits, and how severe it is at most, as a number.
#[derive(Clone, Copy)]
struct Waiting {
    since: Instant,
    worst: i32,
}

/// A channel that is told of alerts.
struct Line {
    channel: Arc<Channel>,
    stamp: u64,
    pace: Pace,
    /// The last alert that was told of, or that opened before it was on.
    told: u64,
    sent: i64,
    waiting: Option<Waiting>,
    /// The number of the turn that is under way.
    busy: Option<u64>,
    /// Whether it was told that this one fails.
    alarmed: bool,
}

impl Line {
    fn wait(&mut self, new: Waiting) {
        let w = self.waiting.get_or_insert(new);
        w.since = w.since.min(new.since);
        w.worst = w.worst.max(new.worst);
    }

    /// Whether it failed so often that somebody has to know, who does not
    /// yet.
    fn alarm(&mut self) -> bool {
        let new = self.pace.failures >= TOO_OFTEN && !self.alarmed;
        self.alarmed |= new;
        new
    }
}

/// The task.
pub struct Teller {
    notices: Arc<Notices>,
    woken: mpsc::Receiver<Wake>,
    shared: Arc<Shared>,
    ingest: Ingest,
    lines: Vec<Line>,
    /// How far each channel was when the hub stopped.
    kept: Kept,
    turns: u64,
}

impl Teller {
    pub fn new(woken: mpsc::Receiver<Wake>, ingest: Ingest) -> Teller {
        let notices = Arc::clone(&ingest.notices);
        Teller {
            kept: Kept::read(&notices.data),
            notices,
            woken,
            shared: Arc::clone(&ingest.shared),
            ingest,
            lines: Vec::new(),
            turns: 0,
        }
    }

    /// Works until the hub stops.
    pub async fn run(mut self) {
        loop {
            if self.follow() {
                self.keep().await;
            }
            let next = self.begin();
            let woken = match next {
                None => Some(self.woken.recv().await),
                Some(at) => {
                    let left = at.saturating_duration_since(Instant::now());
                    kinetio::time::timeout(left, self.woken.recv()).await.ok()
                }
            };
            match woken {
                Some(None) => return,
                Some(Some(Wake::Done(turn))) => self.done(*turn).await,
                Some(Some(Wake::Look)) | None => {}
            }
        }
    }

    /// Takes up what was changed about the channels, and says whether what
    /// is remembered of them is to be written again.
    fn follow(&mut self) -> bool {
        let latest = alerts::lock(&self.shared.open).last_id().max(id_at(now()));
        let mut live = self.notices.live();
        let on = |id| live.book.get(id).is_some_and(Channel::tells);
        let before = self.lines.len();
        self.lines.retain(|l| on(l.channel.id));
        let mut new = self.lines.len() != before;
        let super::Live { book, states } = &mut *live;
        for c in book.channels.iter().filter(|c| c.tells()) {
            let state = states.entry(c.id).or_default();
            let on_from = state.on_from.take();
            let line = self.lines.iter_mut().find(|l| l.channel.id == c.id);
            let line = match line {
                Some(l) if l.stamp == state.stamp => continue,
                Some(l) => l,
                None => {
                    // It is told what opened while the hub was away, or
                    // since it was turned on if it was not on before: this
                    // task may have been busy then, and come here after an
                    // alert that it has to tell.
                    let kept = self.kept.0.remove(&c.id);
                    new |= kept.is_none();
                    let (told, sent) = kept.unwrap_or((on_from.unwrap_or(latest), 0));
                    state.sent = state.sent.max(sent);
                    // Look at once: whoever said that one opened may have
                    // done so before this channel was among the lines.
                    let waiting = Some(Waiting {
                        since: Instant::now(),
                        worst: i32::MAX,
                    });
                    self.lines.push(Line {
                        channel: Arc::new(c.clone()),
                        stamp: state.stamp,
                        pace: Pace::new(matches!(c.to, To::Webhook { .. })),
                        // Not one from a folder with other alerts.
                        told: told.min(latest),
                        sent: state.sent,
                        waiting,
                        busy: None,
                        alarmed: false,
                    });
                    continue;
                }
            };
            line.stamp = state.stamp;
            line.channel = Arc::new(c.clone());
            line.pace = Pace::new(matches!(c.to, To::Webhook { .. }));
            line.alarmed = false;
        }
        // Of a channel that is off or gone nothing is remembered.
        new |= !self.kept.0.is_empty();
        self.kept.0.clear();
        new
    }

    /// Starts every message that is due, and says when the next one is.
    fn begin(&mut self) -> Option<Instant> {
        let worst = self.notices.worst.swap(0, Relaxed);
        let now = Instant::now();
        let mut next: Option<Instant> = None;
        for l in &mut self.lines {
            if worst >= rank(l.channel.min) {
                l.wait(Waiting { since: now, worst });
            }
            let Some(waited) = l.waiting.filter(|_| l.busy.is_none()) else {
                continue;
            };
            let at = l.pace.next(waited.since, waited.worst);
            if at > now {
                next = Some(next.map_or(at, |n| n.min(at)));
                continue;
            }
            self.turns += 1;
            (l.busy, l.waiting) = (Some(self.turns), None);
            let (shared, channel) = (Arc::clone(&self.shared), Arc::clone(&l.channel));
            let notices = Arc::clone(&self.notices);
            let (told, turn) = (l.told, Turn::new(l, self.turns, waited));
            drop(kinetio::spawn(async move {
                let wakes = notices.wakes.clone();
                let take = move || turn.take(&shared.alerts, &notices.telegram, &channel, told);
                let turn = kinetio::spawn_blocking(take).await;
                let _ = wakes.send(Wake::Done(Box::new(turn))).await;
            }));
        }
        next
    }

    async fn done(&mut self, t: Turn) {
        let of = |l: &&mut Line| l.channel.id == t.id && l.busy == Some(t.number);
        let Some(l) = self.lines.iter_mut().find(of) else {
            return;
        };
        l.busy = None;
        let at = now();
        let moved = t.last > l.told;
        if moved {
            (l.told, l.sent) = (t.last, at);
        }
        if t.more || t.failed.is_some() {
            l.wait(t.waited);
        }
        if t.last == 0 && t.failed.is_none() {
            // There was nothing to tell, any more: that proves nothing.
            l.pace.retry_now();
            if let Some(s) = self.notices.live().states.get_mut(&t.id) {
                s.retry = 0;
            }
            return;
        }
        let mut say = None;
        // What failed with other settings says nothing about these.
        let current = t.stamp == l.stamp;
        let mut retry = 0;
        let mut elsewhere = None;
        let problem = match t.failed {
            Some(f) if current => {
                let wait = l.pace.failed(Instant::now(), f.wait);
                retry = at.saturating_add(i64::try_from(wait.as_nanos()).unwrap_or(i64::MAX));
                if l.alarm() {
                    let name = l.channel.name.clone();
                    let text = format!(
                        "Alerts cannot be sent through the channel {name:?}: {}",
                        f.why
                    );
                    say = Some((Severity::High, "channel-failing", name, text));
                }
                elsewhere = f.moved;
                f.why
            }
            Some(_) => String::new(),
            None => {
                l.pace.sent(Instant::now(), t.worst);
                if std::mem::take(&mut l.alarmed) {
                    let name = l.channel.name.clone();
                    let text = format!("Alerts are sent through the channel {name:?} again");
                    say = Some((Severity::Info, "channel-working", name, text));
                }
                t.but
            }
        };
        if let Some(s) = self.notices.live().states.get_mut(&t.id)
            && s.stamp == t.stamp
        {
            (s.problem, s.retry) = (problem, retry);
            s.sent = s.sent.max(l.sent);
        }
        if let Some(chat) = elsewhere {
            self.moved(t.id, chat).await;
        }
        if moved {
            self.keep().await;
        }
        if let Some((severity, action, name, text)) = say {
            self.note(severity, action, &name, &text).await;
        }
    }

    /// Follows a chat that has another number now.
    async fn moved(&self, id: u64, chat: String) {
        let notices = Arc::clone(&self.notices);
        let done = kinetio::spawn_blocking(move || notices.moved(id, &chat)).await;
        if let Err(e) = done {
            eprintln!("wardeon-hub: cannot remember where a chat moved to: {e}");
        }
    }

    /// Remembers how far each channel is. Without it something is told twice
    /// after a restart.
    async fn keep(&self) {
        let of = |l: &Line| (l.channel.id, (l.told, l.sent));
        let kept = Kept(self.lines.iter().map(of).collect());
        let notices = Arc::clone(&self.notices);
        let done = kinetio::spawn_blocking(move || kept.write(&notices.data)).await;
        if let Err(e) = done {
            eprintln!("wardeon-hub: cannot remember which alerts were sent: {e}");
        }
    }

    /// Records how the channel `name` is.
    async fn note(&self, severity: Severity, action: &str, name: &str, text: &str) {
        let mut e = Event::new(now(), source::HUB, Limits::DEFAULT);
        e.set_severity(severity);
        e.set_message(text);
        e.push_field("event.category", "process");
        e.push_field(ecs::EVENT_ACTION, action);
        e.push_field("wardeon.channel", name);
        self.ingest.note(&e).await;
    }
}

impl Turn {
    fn new(of: &Line, number: u64, waited: Waiting) -> Turn {
        Turn {
            id: of.channel.id,
            number,
            stamp: of.stamp,
            waited,
            last: 0,
            worst: 0,
            but: String::new(),
            failed: None,
            more: false,
        }
    }

    /// Tells `c` of what opened after the alert `told`. Waits for the disk
    /// and for the server.
    fn take(mut self, db: &Talus, telegram: &str, c: &Channel, told: u64) -> Turn {
        let pick = match &c.to {
            To::Webhook { .. } => Pick::First(IN_A_TURN),
            To::Telegram { .. } => Pick::Worst(message::IN_A_CHAT),
            To::Email(_) => Pick::Worst(message::IN_A_MAIL),
        };
        let news = match alerts::since(db, told, c.min, now(), pick) {
            Ok(News { total: 0, .. }) => return self,
            Ok(news) => news,
            Err(e) => {
                let why = format!("the hub cannot read its alerts: {e}");
                self.failed = Some(post::Failed::new(why));
                return self;
            }
        };
        let handed = post::alerts(telegram, c, &news);
        let severities = news.alerts.iter().map(|a| rank(a.severity));
        self.worst = severities.max().unwrap_or(0);
        self.more = handed.failed.is_none() && handed.last < news.last;
        (self.last, self.but, self.failed) = (handed.last, handed.but, handed.failed);
        self
    }
}

/// How far each channel is: the last alert it told of, and when that was.
#[derive(Debug, Default, PartialEq, Eq)]
struct Kept(BTreeMap<u64, (u64, i64)>);

const FILE: &str = "told";
const HEAD: &str = "wardeon-told 1";

impl Kept {
    /// Reads the file in `dir`. Without one, or with a damaged one, alerts
    /// are told from now on.
    fn read(dir: &Path) -> Kept {
        let text = std::fs::read_to_string(dir.join(FILE)).unwrap_or_default();
        let mut lines = text.lines();
        let mut kept = Kept::default();
        if lines.next() != Some(HEAD) {
            return kept;
        }
        for line in lines {
            let mut n = line.split(' ');
            let mut read = || {
                let (id, told) = (n.next()?.parse().ok()?, n.next()?.parse().ok()?);
                Some((id, (told, n.next()?.parse().ok()?)))
            };
            kept.0.extend(read());
        }
        kept
    }

    fn write(&self, dir: &Path) -> std::io::Result<()> {
        let mut text = format!("{HEAD}\n");
        for (id, (told, sent)) in &self.0 {
            let _ = writeln!(text, "{id} {told} {sent}");
        }
        replace(dir, FILE, &text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failing_channel_raises_one_alarm_and_not_at_once() {
        let channel = Channel {
            id: 1,
            name: "On call".into(),
            enabled: true,
            min: crate::proto::wardeon::v1::Severity::High,
            only_reports: false,
            console: String::new(),
            to: To::Telegram {
                token: String::new(),
                chat: String::new(),
            },
        };
        let mut l = Line {
            channel: Arc::new(channel),
            stamp: 1,
            pace: Pace::new(true),
            told: 0,
            sent: 0,
            waiting: None,
            busy: None,
            alarmed: false,
        };
        let mut fails = || {
            l.pace.failed(Instant::now(), None);
            l.alarm()
        };
        let alarms: Vec<_> = (0..7).map(|_| fails()).collect();
        assert_eq!(alarms, [false, false, false, true, false, false, false]);
    }
}
