// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Telling people and programs of new alerts (ADR 0013).
//!
//! The alerts in the store are the queue: for each [channel](channel) the hub
//! remembers the last alert that was told and looks for what came after it.
//! So nothing is held in memory twice, and nothing is lost when the hub
//! stops, a server is away for a day, or a thousand alerts open at once.
//!
//! The thread that takes events only says that an alert opened
//! ([`Notices::opened`]). A [task](teller) decides when a message goes, and
//! hands it over on a thread that may wait.

pub mod channel;
pub mod message;
mod pace;
mod post;
mod teller;

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use kinetio::sync::mpsc;

use crate::accounts::Failed;
use crate::alerts::{self, rank};
use crate::config::Settings;
use crate::proto::wardeon::v1 as pb;
use crate::reports::edition::Edition;
use crate::reports::{CHANNEL_OFF, NO_CHANNEL};
use crate::state;
pub use channel::Channel;
use channel::{Book, MAX_CHANNELS, To, check_token};
pub use message::{when, which};
pub use post::Failed as Untaken;
pub use teller::Teller;
use teller::Wake;

/// Messages somebody waits for, or that say what an administrator changed, at
/// once. Each holds a thread for up to a minute.
const MAX_CALLS: usize = 4;

/// Nobody wants to be told.
const NOBODY: i32 = i32::MAX;

/// The channels, for the API, the thread that takes events and the task.
pub struct Notices {
    data: PathBuf,
    telegram: String,
    live: Mutex<Live>,
    /// Held while the file is written, which nobody else has to wait for.
    changing: Mutex<()>,
    /// The least severe alert anybody wants to be told of, as a number.
    least: AtomicI32,
    /// The most severe one that opened and the task has not seen.
    worst: AtomicI32,
    /// The highest number of an alert that opened.
    last: AtomicU64,
    wakes: mpsc::Sender<Wake>,
    calls: AtomicUsize,
}

#[derive(Default)]
struct Live {
    book: Book,
    states: HashMap<u64, State>,
}

/// How a channel is doing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// Grows whenever there is reason to forget that it failed.
    stamp: u64,
    /// The id of an alert that would have opened when it was turned on, until
    /// the task has seen that it is on.
    on_from: Option<u64>,
    /// When it took an alert last; 0 if never.
    pub sent: i64,
    pub problem: String,
    /// When it is tried again; 0 for not.
    pub retry: i64,
}

/// What a change of a channel came to.
pub struct Change {
    pub now: Channel,
    pub before: Option<Channel>,
    /// The secret of a webhook, if it is new.
    pub secret: Option<String>,
}

/// One of [`MAX_CALLS`].
pub struct Call(Arc<Notices>);

impl Drop for Call {
    fn drop(&mut self) {
        self.0.calls.fetch_sub(1, Relaxed);
    }
}

impl Notices {
    /// Reads the channels in the hub's folder. The second is for the task.
    ///
    /// # Errors
    /// If the file with them is there and cannot be read.
    pub fn open(settings: &Settings) -> io::Result<(Arc<Notices>, mpsc::Receiver<Wake>)> {
        let book = Book::open(&settings.data)?;
        if book.unread() > 0 {
            eprintln!(
                "wardeon-hub: {} channel(s) for alerts are not used: this version cannot read them",
                book.unread()
            );
        }
        let (wakes, woken) = mpsc::channel(16);
        let notices = Notices {
            data: settings.data.clone(),
            telegram: settings.telegram.clone(),
            live: Mutex::default(),
            changing: Mutex::default(),
            least: AtomicI32::new(NOBODY),
            worst: AtomicI32::new(0),
            last: AtomicU64::new(0),
            wakes,
            calls: AtomicUsize::new(0),
        };
        notices.take_up(book);
        Ok((Arc::new(notices), woken))
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take_up(&self, book: Book) {
        let on = book.channels.iter().filter(|c| c.tells());
        let least = on.map(|c| rank(c.min)).min().unwrap_or(NOBODY);
        // An alert that opened within this millisecond, or before the clock
        // was set back, has a number above the one of this moment.
        let from = alerts::id_at(state::now()).max(self.last.load(Relaxed));
        let mut live = self.live();
        let Live {
            book: before,
            states,
        } = &mut *live;
        for c in book.channels.iter().filter(|c| c.tells()) {
            let was_on = before.get(c.id).is_some_and(Channel::tells);
            if !was_on {
                states.entry(c.id).or_default().on_from = Some(from);
            }
        }
        live.book = book;
        drop(live);
        self.least.store(least, Relaxed);
        self.look();
    }

    /// Has the task look at what changed. If its queue is full it is about
    /// to.
    fn look(&self) {
        let _ = self.wakes.try_send(Wake::Look);
    }

    /// Alerts opened, the most severe of this severity as a number and the
    /// latest with the number `last`, and are stored.
    pub fn opened(&self, worst: i32, last: u64) {
        self.last.fetch_max(last, Relaxed);
        if worst >= self.least.load(Relaxed) {
            self.worst.fetch_max(worst, Relaxed);
            self.look();
        }
    }

    /// The channels and how each is doing, and how many more there are that
    /// cannot be read.
    pub fn all(&self) -> (Vec<(Channel, State)>, usize) {
        let live = self.live();
        let of = |c: &Channel| (c.clone(), live.states.get(&c.id).cloned());
        let all = live.book.channels.iter().map(of);
        let all = all.map(|(c, s)| (c, s.unwrap_or_default())).collect();
        (all, live.book.unread())
    }

    /// The channel with this number.
    pub fn get(&self, id: u64) -> Option<Channel> {
        self.live().book.get(id).cloned()
    }

    /// Changes the channels, in the file first. Waits for the disk.
    fn change<T>(&self, change: impl FnOnce(&mut Book) -> Result<T, String>) -> Result<T, Failed> {
        let _one = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut book = self.live().book.clone();
        let done = change(&mut book).map_err(Failed::Asked)?;
        book.save(&self.data).map_err(Failed::File)?;
        self.take_up(book);
        Ok(done)
    }

    /// Adds a channel, or changes the one with the same number.
    ///
    /// # Errors
    /// If it makes no sense, or the file cannot be written.
    pub fn set(&self, given: pb::Channel) -> Result<Change, Failed> {
        let change = self.change(|book| {
            let id = given.id;
            if id == 0 {
                if book.channels.len() + book.unread() >= MAX_CHANNELS {
                    return Err(format!("there are {MAX_CHANNELS} channels, the most"));
                }
                let last = book.channels.iter().map(|c| c.id).max().unwrap_or(0);
                let now = u64::try_from(state::now() / 1_000_000).unwrap_or(0);
                let (now, secret) = Channel::new(now.max(last + 1), given, None)?;
                book.channels.push(now.clone());
                return Ok(Change {
                    now,
                    before: None,
                    secret,
                });
            }
            let at = book.channels.iter_mut().find(|c| c.id == id);
            let at = at.ok_or("this channel is gone")?;
            let (now, secret) = Channel::new(id, given, Some(at))?;
            let before = Some(std::mem::replace(at, now.clone()));
            Ok(Change {
                now,
                before,
                secret,
            })
        })?;
        self.forgive(change.now.id);
        Ok(change)
    }

    /// Removes a channel.
    ///
    /// # Errors
    /// If there is none with this number, or the file cannot be written.
    pub fn remove(&self, id: u64) -> Result<Channel, Failed> {
        let gone = self.change(|book| {
            let at = book.channels.iter().position(|c| c.id == id);
            at.map(|at| book.channels.remove(at))
                .ok_or_else(|| "this channel is gone already".to_owned())
        })?;
        self.live().states.remove(&id);
        Ok(gone)
    }

    /// Writes messages for the chat of `id` to where Telegram moved it.
    fn moved(&self, id: u64, to: &str) -> Result<(), Failed> {
        self.change(|book| {
            let c = book.channels.iter_mut().find(|c| c.id == id);
            if let Some(To::Telegram { chat, .. }) = c.map(|c| &mut c.to) {
                to.clone_into(chat);
            }
            Ok(())
        })?;
        self.forgive(id);
        Ok(())
    }

    /// Has a channel that failed tried again now.
    fn forgive(&self, id: u64) {
        let mut live = self.live();
        let s = live.states.entry(id).or_default();
        s.stamp += 1;
        (s.problem, s.retry) = (String::new(), 0);
        drop(live);
        self.look();
    }

    /// Room for a call somebody else has to answer; `None` if there are too
    /// many already.
    pub fn call(self: &Arc<Self>) -> Option<Call> {
        let before = self.calls.fetch_add(1, Relaxed);
        // Given back if there is no room.
        let call = Call(Arc::clone(self));
        (before < MAX_CALLS).then_some(call)
    }

    /// Sends a message that says it is a test, and waits for it to be taken.
    ///
    /// # Errors
    /// If it is not.
    pub fn test(&self, c: &Channel) -> Result<(), String> {
        let but = post::say(&self.telegram, c, &message::Say::Test).map_err(|f| f.why)?;
        if !but.is_empty() {
            return Err(but);
        }
        self.forgive(c.id);
        Ok(())
    }

    /// Sends `e` through the channel `id`, and waits for it to be taken. Gives
    /// what the server said though it took it.
    ///
    /// # Errors
    /// If it was not taken.
    pub fn report(&self, id: u64, e: &Edition) -> Result<String, Untaken> {
        let channel = || match self.get(id) {
            Some(c) if c.enabled => Ok(c),
            Some(_) => Err(Untaken::new(CHANNEL_OFF)),
            None => Err(Untaken::new(NO_CHANNEL)),
        };
        let say = message::Say::Report(e);
        let done = post::say(&self.telegram, &channel()?, &say);
        let Some(chat) = done.as_ref().err().and_then(|f| f.moved.as_deref()) else {
            return done;
        };
        // It has another number now.
        if let Err(e) = self.moved(id, chat) {
            eprintln!("wardeon-hub: cannot remember where a chat moved to: {e}");
            return done;
        }
        post::say(&self.telegram, &channel()?, &say)
    }

    /// Says where `c` leads what changed about it. If that fails the log says
    /// so, and what happened is an event anyway.
    pub fn note(&self, c: &Channel, what: &str) {
        if let Err(f) = post::say(&self.telegram, c, &message::Say::Note(what)) {
            eprintln!(
                "wardeon-hub: {} was not told that it changed: {}",
                c.name, f.why
            );
        }
    }

    /// The chats of the bot with `token`, or of that of the channel `id`.
    ///
    /// # Errors
    /// If there is no token or Telegram does not say.
    pub fn chats(&self, token: &str, id: u64) -> Result<Vec<pb::TelegramChat>, String> {
        let token = match self.get(id).map(|c| c.to) {
            Some(To::Telegram { token: kept, .. }) if token.is_empty() => kept,
            _ => token.trim().to_owned(),
        };
        check_token(&token)?;
        post::chats(&self.telegram, &token).map_err(|f| f.why)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::testing::Dir;

    fn open(dir: &Dir) -> Arc<Notices> {
        let data = dir.path().display().to_string();
        let settings = Settings::read(|n| (n == "WARDEON_HUB_DATA").then(|| data.clone()));
        Notices::open(&settings.unwrap()).unwrap().0
    }

    fn hook(name: usize) -> pb::Channel {
        pb::Channel {
            name: name.to_string(),
            min_severity: pb::Severity::High,
            enabled: true,
            to: Some(pb::channel::To::Webhook(pb::WebhookChannel {
                url: "https://example.com/hook".into(),
                ..pb::WebhookChannel::default()
            })),
            ..pb::Channel::default()
        }
    }

    #[test]
    fn a_channel_is_not_told_of_an_alert_of_the_moment_before_it_was_on() {
        let dir = Dir::new();
        let n = open(&dir);
        // The clock has not moved on since the alert, or was set back.
        let alert = alerts::id_at(state::now() + 60_000_000_000) + 1;
        n.opened(0, alert);
        let id = n.set(hook(1)).unwrap().now.id;
        let from = n.live().states.get(&id).unwrap().on_from;
        assert_eq!(from, Some(alert));
    }

    #[test]
    fn there_are_never_more_channels_than_the_most() {
        let dir = Dir::new();
        // One of a later version counts too.
        let later = "wardeon-channels 1\nchannel 7\nkind carrier-pigeon\n";
        std::fs::write(dir.path().join("channels"), later).unwrap();
        let n = open(&dir);
        let add = |name: usize| n.set(hook(name));
        let ids: Vec<_> = (1..MAX_CHANNELS).map(|i| add(i).unwrap().now.id).collect();
        assert!(matches!(add(0), Err(Failed::Asked(why)) if why.contains("20 channels")));
        for id in ids {
            n.remove(id).unwrap();
        }
        // Of what is gone nothing is kept.
        assert!(n.live().states.is_empty());
        assert_eq!(n.all().1, 1);
        add(0).unwrap();
    }
}
