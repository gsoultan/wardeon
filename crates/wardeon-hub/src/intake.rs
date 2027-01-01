// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Events from programs that were not made for this hub.
//!
//! What sends logs over HTTP can send them here with an agent's key: to
//! `/intake` as JSON or as lines, to `/gelf` in Graylog's format, and to
//! `/services/collector` as if it were Splunk's collector, which most can be
//! set up for. The console does not use these addresses: they take what
//! programs send already, where everything else the hub does is a service.
//!
//! The key is looked at before what is sent is read, and no more of that is
//! held at once than [`MAX_HELD`]. It goes to the thread that stores in
//! pieces, one after another. If one cannot be stored the sender is told to
//! send everything again later, so that something may be stored twice but
//! nothing is lost.

mod feed;

use std::collections::HashMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use kinetio_http::compress::{InflateError, gunzip};
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{HeaderList, Method, Request, Response, Router, Service, StatusCode, routing};
use wardeon_core::wire::Batch;
use wardeon_core::{Event, Limits};

use crate::access::{Access, Unknown};
use crate::ingest::Ingest;
use crate::state::now;
use feed::{Beside, Feed, Form};

/// The most that is taken at once, before and after it is unpacked. Programs
/// send a few MiB at most.
const MAX_BODY: usize = 4 << 20;
/// The most of it that is held, and of one sender. A body that is packed
/// takes its own size and what may be in it.
const MAX_HELD: usize = 16 << 20;
const MAX_HELD_EACH: usize = MAX_HELD / 2;
/// How long a body may take to come.
const BODY_TIME: Duration = Duration::from_secs(if cfg!(test) { 4 } else { 30 });
/// When a program should try again that was turned away.
const AGAIN: &str = "5";
/// What goes to the thread that stores at once. One event more may come on
/// top of it, which is at most about 300 KiB.
const MAX_BATCH: usize = 256 * 1024;
const MAX_EVENTS: u32 = 8 * 1024;
/// The longest thing an address may say of what is sent to it.
const MAX_BESIDE: usize = 256;

/// The addresses events are sent to, and how what comes there is read.
const TAKES: [(&str, Form); 7] = [
    ("/intake", Form::Any),
    ("/gelf", Form::Gelf),
    ("/services/collector", Form::Collector),
    ("/services/collector/event", Form::Collector),
    ("/services/collector/event/1.0", Form::Collector),
    ("/services/collector/raw", Form::Raw),
    ("/services/collector/raw/1.0", Form::Raw),
];
/// Where Splunk's collector says how it is.
const HEALTH: [&str; 2] = [
    "/services/collector/health",
    "/services/collector/health/1.0",
];

/// What programs send events to. One for each core that serves.
#[derive(Clone)]
pub struct Intake {
    ingest: Ingest,
    access: Arc<Access>,
    held: Arc<Mutex<Held>>,
}

/// The addresses programs send to before all others. They are asked first
/// because what is sent looks like a call: both are JSON.
pub struct Front<S> {
    ours: Router,
    rest: S,
}

impl<S> Front<S> {
    fn is_ours(req: &Request<'_>) -> bool {
        let path = req.path();
        TAKES.iter().any(|(p, _)| *p == path) || HEALTH.contains(&path)
    }
}

impl<S: Service> Service for Front<S> {
    async fn call(&self, req: Request<'_>) -> Response {
        if Self::is_ours(&req) {
            self.ours.call(req).await
        } else {
            self.rest.call(req).await
        }
    }

    fn is_stream(&self, req: &Request<'_>) -> bool {
        if Self::is_ours(req) {
            self.ours.is_stream(req)
        } else {
            self.rest.is_stream(req)
        }
    }

    async fn call_stream(&self, req: Request<'_>, body: BodyReader, res: ResponseWriter) {
        if Self::is_ours(&req) {
            self.ours.call_stream(req, body, res).await;
        } else {
            self.rest.call_stream(req, body, res).await;
        }
    }
}

/// How much is held, and for whom.
#[derive(Default)]
struct Held {
    all: usize,
    of: HashMap<String, usize>,
}

/// A part of what is held, until it is dropped.
struct Hold {
    held: Arc<Mutex<Held>>,
    sender: String,
    bytes: usize,
}

impl Hold {
    fn new(held: &Arc<Mutex<Held>>, sender: &str) -> Hold {
        Hold {
            held: Arc::clone(held),
            sender: sender.to_owned(),
            bytes: 0,
        }
    }

    /// Makes it `bytes`, unless that is more than may be held.
    fn set(&mut self, bytes: usize) -> bool {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let all = held.all - self.bytes + bytes;
        let each = held.of.get(&self.sender).copied().unwrap_or(0) - self.bytes + bytes;
        if bytes > self.bytes && (all > MAX_HELD || each > MAX_HELD_EACH) {
            return false;
        }
        held.all = all;
        if each == 0 {
            held.of.remove(&self.sender);
        } else if let Some(e) = held.of.get_mut(&self.sender) {
            *e = each;
        } else {
            held.of.insert(self.sender.clone(), each);
        }
        self.bytes = bytes;
        true
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.set(0);
    }
}

/// Why nothing, or not everything, of what was sent was taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum No {
    Sender(Unknown),
    /// More than [`MAX_BODY`].
    TooLarge,
    /// Packed in a way this does not know.
    Packed,
    /// Packed, and broken.
    Broken,
    /// It did not come to its end in time.
    Slow,
    /// The hub holds as much as it may, or cannot store now.
    Busy,
    /// Who sent it is gone.
    Gone,
}

impl No {
    /// The answer's status, what Splunk's collector would say, and its
    /// number for that.
    fn answer(self) -> (StatusCode, u8, &'static str) {
        match self {
            No::Sender(Unknown::NoKey) => (
                StatusCode::UNAUTHORIZED,
                2,
                "Token is required: send the key of an agent, which the console's Agents page gives",
            ),
            No::Sender(Unknown::Key) => (
                StatusCode::FORBIDDEN,
                4,
                "Invalid token: the hub does not know this key; add an agent on the console's \
                 Agents page and send the key it gives",
            ),
            No::TooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                6,
                "more than 4 MiB at once; send less at a time",
            ),
            No::Packed => (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                6,
                "content-encoding may be gzip or nothing",
            ),
            No::Broken => (
                StatusCode::BAD_REQUEST,
                6,
                "Invalid data format: this is no gzip, or not all of it",
            ),
            No::Slow => (
                StatusCode::REQUEST_TIMEOUT,
                6,
                "what was sent took more than 30 seconds to come",
            ),
            No::Busy | No::Gone => (
                StatusCode::SERVICE_UNAVAILABLE,
                9,
                "Server is busy: send it again later",
            ),
        }
    }
}

impl Intake {
    pub fn new(ingest: &Ingest, access: &Arc<Access>) -> Intake {
        Intake {
            ingest: ingest.clone(),
            access: Arc::clone(access),
            held: Arc::default(),
        }
    }

    /// Puts the addresses in front of `rest`, which has all others.
    pub fn before<S: Service>(&self, rest: S) -> Front<S> {
        let me = Rc::new(self.clone());
        let mut ours = Router::new();
        for (path, form) in TAKES {
            let me = Rc::clone(&me);
            let take = routing::stream(
                Method::Post,
                async move |req: Request<'_>, body: BodyReader, res: ResponseWriter| {
                    me.answer(form, &req, body, res).await;
                },
            );
            // Docker asks with OPTIONS whether there is a collector.
            let take = match form {
                Form::Collector | Form::Raw => take.options(healthy),
                Form::Any | Form::Gelf => take,
            };
            ours = ours.route(path, take);
        }
        for path in HEALTH {
            ours = ours.route(path, routing::get(healthy).options(healthy));
        }
        Front { ours, rest }
    }

    async fn answer(
        &self,
        form: Form,
        req: &Request<'_>,
        body: BodyReader,
        mut res: ResponseWriter,
    ) {
        let taken = self.take(form, req, body).await;
        let (status, text) = told(form, taken);
        let mut headers = HeaderList::new();
        // Neither can fail: both are fixed words.
        let _ = headers.insert("content-type", "application/json");
        if status == StatusCode::SERVICE_UNAVAILABLE {
            let _ = headers.insert("retry-after", AGAIN);
        }
        if status == StatusCode::UNAUTHORIZED {
            let _ = headers.insert("www-authenticate", "Bearer");
        }
        res.send_sized_head(status, headers, text.len() as u64);
        // Who is gone needs no answer.
        let _ = res.write(text.as_bytes()).await;
    }

    /// Takes the events in `body`, and says how many they were.
    async fn take(&self, form: Form, req: &Request<'_>, mut body: BodyReader) -> Result<u64, No> {
        let sender = self.access.program(req).map_err(No::Sender)?;
        let packed = match req.header("content-encoding").map(str::trim) {
            None | Some("" | "identity") => false,
            Some(e) if e.eq_ignore_ascii_case("gzip") => true,
            Some(_) => return Err(No::Packed),
        };
        let says = req.header("content-length").and_then(|l| l.parse().ok());
        if says.is_some_and(|l: u64| l > MAX_BODY as u64) {
            return Err(No::TooLarge);
        }
        let mut hold = Hold::new(&self.held, &sender);
        let mut came = Vec::new();
        let read = whole(&mut body, &mut came, &mut hold);
        kinetio::time::timeout(BODY_TIME, read)
            .await
            .map_err(|_| No::Slow)??;
        // Nothing else begins like this, and not everybody says so.
        if packed || came.starts_with(&[0x1f, 0x8b]) {
            if !hold.set(came.len() + MAX_BODY) {
                return Err(No::Busy);
            }
            let mut out = Vec::new();
            gunzip(&came, &mut out, MAX_BODY).map_err(|e| match e {
                InflateError::TooLarge => No::TooLarge,
                InflateError::Corrupt => No::Broken,
            })?;
            came = out;
            hold.set(came.len());
        }
        let beside = beside(req);
        let taken = self.store(&sender, form, &text(came), &beside).await;
        drop(hold);
        taken
    }

    /// Stores the events in `text`.
    async fn store(
        &self,
        sender: &str,
        form: Form,
        text: &str,
        beside: &Beside,
    ) -> Result<u64, No> {
        let mut feed = Feed::new(text, form, beside, now());
        let mut event = Event::new(0, "", Limits::DEFAULT);
        let mut batch = Batch::new();
        batch.clear(sender);
        let mut taken = 0;
        loop {
            let more = feed.next(&mut event);
            if more {
                batch.push(&event);
            }
            if batch.encoded_len() >= MAX_BATCH || batch.len() >= MAX_EVENTS || !more {
                if !batch.is_empty() {
                    taken += u64::from(batch.len());
                    batch = self.give(batch).await?;
                    batch.clear(sender);
                }
                if !more {
                    break;
                }
            }
        }
        self.access.took(sender, taken);
        Ok(taken)
    }

    /// Has `batch` stored, and gives it back to be used again.
    async fn give(&self, batch: Batch) -> Result<Batch, No> {
        let answer = self.ingest.give(batch).await.ok_or(No::Busy)?;
        match answer.await {
            Ok((batch, Ok(_))) => Ok(batch),
            _ => Err(No::Busy),
        }
    }
}

/// Reads `body` to its end into `into`, as long as it may be held.
async fn whole(body: &mut BodyReader, into: &mut Vec<u8>, hold: &mut Hold) -> Result<(), No> {
    while body.read(into).await.map_err(|_| No::Gone)? > 0 {
        if into.len() > MAX_BODY {
            return Err(No::TooLarge);
        }
        if !hold.set(into.len()) {
            return Err(No::Busy);
        }
    }
    Ok(())
}

/// `bytes` as text. What is none becomes question marks, of which there are
/// never more than there were bytes.
fn text(mut bytes: Vec<u8>) -> String {
    let mut from = 0;
    while let Some(Err(e)) = bytes.get(from..).map(std::str::from_utf8) {
        let start = from + e.valid_up_to();
        let end = e.error_len().map_or(bytes.len(), |n| start + n);
        if let Some(bad) = bytes.get_mut(start..end) {
            bad.fill(b'?');
        }
        from = end;
    }
    String::from_utf8(bytes).unwrap_or_default()
}

/// What the address says of everything sent to it, as Splunk's collector
/// takes it.
fn beside(req: &Request<'_>) -> Beside {
    let get = |name| {
        let value = req.query_param(name).unwrap_or_default();
        value.chars().take(MAX_BESIDE).collect()
    };
    Beside {
        host: get("host"),
        source: get("source"),
        kind: get("sourcetype"),
        index: get("index"),
    }
}

/// The answer, in the words the sender expects.
fn told(form: Form, taken: Result<u64, No>) -> (StatusCode, String) {
    let collector = matches!(form, Form::Collector | Form::Raw);
    match taken {
        Ok(0) if collector => (
            StatusCode::BAD_REQUEST,
            r#"{"text":"No data","code":5}"#.to_owned(),
        ),
        Ok(_) if collector => (StatusCode::OK, r#"{"text":"Success","code":0}"#.to_owned()),
        Ok(n) if form == Form::Gelf => (StatusCode::ACCEPTED, format!(r#"{{"accepted":{n}}}"#)),
        Ok(n) => (StatusCode::OK, format!(r#"{{"accepted":{n}}}"#)),
        Err(no) => {
            let (status, code, text) = no.answer();
            (status, format!(r#"{{"text":"{text}","code":{code}}}"#))
        }
    }
}

async fn healthy(_: Request<'_>) -> Response {
    Response::new(StatusCode::OK)
        .header("content-type", "application/json")
        .body(r#"{"text":"HEC is healthy","code":17}"#)
}
