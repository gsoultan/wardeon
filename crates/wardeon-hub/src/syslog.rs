// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Taking the log lines of devices that cannot run an agent: syslog and
//! Graylog's GELF over UDP, TCP and TLS (ADR 0017 and 0019), and NetFlow over
//! UDP (ADR 0037).
//!
//! One thread does it, and only in a hub that was told where to listen. Over
//! UDP nobody waits: what the thread does not read in time the system throws
//! away. So it does nothing but read, look up the device and put the line
//! with others of the same device; the thread that takes events reads and
//! stores them. While that is at work the next lines gather, so the faster
//! they come the more of them share one write, and a single one never waits
//! for company.

mod desk;
mod flows;
mod frames;
mod gelf;
mod net;
mod overrun;
mod watch;

use std::io;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use kinetio::net::{TcpListener, UdpSocket};
use kinetio::sync::mpsc;
use wardeon_detect::decode::device;

use crate::config::{NETFLOW, SYSLOG, SYSLOG_TLS};
use crate::devices::Devices;
use crate::ingest::Ingest;
use crate::state::Shared;
use crate::{door, tls};

use desk::Desk;
#[cfg(test)]
pub use gelf::tests::{cut, zipped};
use net::{Listener, Seats};
use watch::Watch;

/// The longest line; more of it is cut. As long as the message of an event
/// may be.
const MAX_LINE: usize = 16 * 1024;
/// How long the last lines may take to store when the hub stops.
const LAST: Duration = Duration::from_secs(5);
/// Connections of devices open at once. Each takes a file, and the hub needs
/// some for everybody else.
const CONNECTIONS: std::ops::RangeInclusive<usize> = 16..=1000;

/// The thread that listens.
pub struct Syslog {
    stop: mpsc::Sender<()>,
    thread: std::thread::JoinHandle<()>,
}

/// Starts listening where the settings say, if they do.
///
/// # Errors
/// If the hub cannot listen there or cannot start the thread; the message
/// names the setting.
pub fn start(
    shared: &Shared,
    devices: &Arc<Devices>,
    ingest: &Ingest,
) -> io::Result<Option<Syslog>> {
    let settings = &shared.settings;
    let named = |name: &str, at: &str, e: io::Error| {
        io::Error::new(e.kind(), format!("cannot listen on {at} ({name}): {e}"))
    };
    let mut listeners = Vec::new();
    let mut counts = Vec::new();
    let mut udp = |at: &Option<String>, name| -> io::Result<Option<UdpSocket>> {
        let Some(at) = at else { return Ok(None) };
        let socket = UdpSocket::bind(at.as_str()).map_err(|e| named(name, at, e))?;
        counts.push(overrun::Count::new(socket.local_addr()?));
        Ok(Some(socket))
    };
    let lines = udp(&settings.syslog, SYSLOG)?;
    let flows = udp(&settings.netflow, NETFLOW)?;
    if let Some(at) = &settings.syslog {
        let l = TcpListener::bind(at.as_str()).map_err(|e| named(SYSLOG, at, e))?;
        listeners.push(Listener::new(l, None));
    }
    if let Some((at, files)) = &settings.syslog_tls {
        let tls = tls(files, &[])?;
        let l = TcpListener::bind(at.as_str()).map_err(|e| named(SYSLOG_TLS, at, e))?;
        listeners.push(Listener::new(l, Some(tls)));
    }
    if listeners.is_empty() && flows.is_none() {
        return Ok(None);
    }
    let most = door::left(settings).clamp(*CONNECTIONS.start(), *CONNECTIONS.end());
    let (stop, mut stopped) = mpsc::channel(1);
    let (devices, ingest) = (Arc::clone(devices), ingest.clone());
    // No spinning: nothing may come for hours.
    let runtime = kinetio::Builder::new().spin(Duration::ZERO).workers(1);
    let thread = std::thread::Builder::new()
        .name("wardeon-syslog".into())
        .spawn(move || match runtime.build() {
            Ok(rt) => rt.block_on(async {
                let watch = Watch::new(Arc::clone(&devices), ingest.clone());
                let desk = Rc::new(Desk::new(devices, ingest, counts));
                let seats = Rc::new(Seats::new(most));
                // They end with the runtime.
                drop(kinetio::spawn(watch.run()));
                let stored = kinetio::spawn(Rc::clone(&desk).store());
                if let Some(s) = lines {
                    drop(kinetio::spawn(net::datagrams(Rc::clone(&desk), s)));
                }
                if let Some(s) = flows {
                    drop(kinetio::spawn(net::flows(Rc::clone(&desk), s)));
                }
                for l in listeners {
                    drop(kinetio::spawn(l.run(Rc::clone(&desk), Rc::clone(&seats))));
                }
                let _ = stopped.recv().await;
                desk.stop();
                let _ = kinetio::time::timeout(LAST, stored).await;
            }),
            Err(e) => eprintln!("wardeon-hub: cannot listen to devices: {e}"),
        })?;
    Ok(Some(Syslog { stop, thread }))
}

impl Syslog {
    /// Stores what has come, and ends the thread.
    pub fn stop(self) {
        let _ = self.stop.try_send(());
        let _ = self.thread.join();
    }
}

/// Shown for what somebody sent who is no device, and is not unpacked.
const PACKED: &str = "GELF, packed or in pieces. Wardeon reads it once its sender is a device.";

/// What wrote `line`, such as "Cisco ASA", or nothing if it does not say.
fn kind(line: &str) -> &'static str {
    use wardeon_core::{Event, Limits, source};
    let mut e = Event::new(crate::state::now(), source::SYSLOG, Limits::DEFAULT);
    e.set_message(line);
    wardeon_detect::decode::decode(&mut e, &mut Default::default());
    named(line.as_bytes(), e.source())
}

/// The same for a line that was read and is of this `source`.
fn named(line: &[u8], source: &str) -> &'static str {
    match device(source) {
        "" if is_gelf(line) => "GELF",
        kind => kind,
    }
}

/// Whether `line` is in Graylog's format, as far as its beginning says.
fn is_gelf(line: &[u8]) -> bool {
    let start = line.get(..256).unwrap_or(line);
    let has = |name: &[u8]| start.windows(name.len()).any(|w| w == name);
    line == PACKED.as_bytes()
        || line.starts_with(b"{") && (has(b"\"short_message\"") || has(b"\"version\":\"1.1\""))
}
