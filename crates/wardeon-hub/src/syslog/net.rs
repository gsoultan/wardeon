// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Reading datagrams and connections.
//!
//! Only a device gets a connection, and who it is is settled by its address
//! before anything is read, so nobody else can make the hub keep memory or
//! do the work of TLS. A device may be quiet for days, so a connection is not
//! closed for that: what it says first after that would be lost. Instead the
//! one that said nothing for longest makes room for a new one.

use std::cell::{Cell, RefCell};
use std::net::IpAddr;
use std::pin::pin;
use std::rc::Rc;
use std::time::{Duration, Instant};

use kinetio::net::{TcpListener, TcpStream, UdpSocket};
use kinetio::sync::CancellationToken;
use kinetio_http_tls::{Connection, ServerConfig};

use super::desk::Desk;
use super::flows::Reader;
use super::frames::{Frames, trim};
use super::gelf::{Came, Pieces, is_no_text};
use super::{MAX_LINE, PACKED};
use crate::proto::wardeon::v1::SyslogTransport as Way;

/// Connections of one address. A device needs one, and has two while it
/// makes a new one; several may share an address behind a NAT.
const EACH: usize = 20;
/// The longest datagram there is.
const DATAGRAM: usize = 65_535;
/// Read from a connection at once.
const READ: usize = 8 * 1024;
/// How long TLS may take to begin, and what the hub has to say to get out.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// How long the end of a line may come after its beginning.
const LINE: Duration = Duration::from_secs(5);
/// How long to wait after something the system refused, such as one more
/// file.
const BREATHE: Duration = Duration::from_millis(250);

/// Takes what comes as datagrams, each of which is one line or a part of one.
pub async fn datagrams(desk: Rc<Desk>, socket: UdpSocket) {
    let mut buf = Vec::with_capacity(DATAGRAM);
    let mut pieces = Pieces::default();
    loop {
        let (got, back) = {
            let mut next = pin!(socket.recv_from(buf));
            loop {
                let Some(until) = pieces.until() else {
                    break next.await;
                };
                let now = Instant::now();
                if until > now
                    && let Ok(r) = kinetio::time::timeout(until - now, next.as_mut()).await
                {
                    break r;
                }
                pieces.expire(Instant::now(), |from| desk.broken(from));
            }
        };
        buf = back;
        match got {
            Ok((_, from)) => datagram(&desk, &mut pieces, from.ip(), &buf),
            Err(_) => kinetio::time::sleep(BREATHE).await,
        }
        buf.clear();
    }
}

/// Takes what comes as NetFlow.
pub async fn flows(desk: Rc<Desk>, socket: UdpSocket) {
    let mut buf = Vec::with_capacity(DATAGRAM);
    let mut reader = Reader::default();
    loop {
        let (got, back) = socket.recv_from(buf).await;
        buf = back;
        match got {
            Ok((_, from)) => desk.flows(from.ip(), &buf, &mut reader),
            Err(_) => kinetio::time::sleep(BREATHE).await,
        }
        buf.clear();
    }
}

fn datagram(desk: &Desk, pieces: &mut Pieces, from: IpAddr, bytes: &[u8]) {
    let came = if !is_no_text(bytes) {
        Came::Text(bytes, false)
    } else if desk.still(from) {
        pieces.take(from, bytes, Instant::now(), |from| desk.broken(from))
    } else {
        Came::Text(PACKED.as_bytes(), false)
    };
    match came {
        Came::Text(text, cut) => {
            let line = trim(text);
            // An object is read before it is cut, so that what comes last in
            // it is not lost.
            let most = if line.starts_with(b"{") {
                usize::MAX
            } else {
                MAX_LINE
            };
            let kept = line.get(..most).unwrap_or(line);
            if !kept.is_empty() {
                desk.line(from, Way::Udp, kept, cut || kept.len() < line.len());
            }
        }
        Came::Piece => {}
        Came::Broken => desk.broken(from),
    }
}

/// A connection and who has it.
struct Seat {
    from: IpAddr,
    stream: TcpStream,
    used: Cell<Instant>,
    /// Somebody else needs it.
    gone: CancellationToken,
}

/// The connections there are.
pub struct Seats {
    most: usize,
    all: RefCell<Vec<Rc<Seat>>>,
}

impl Seats {
    pub fn new(most: usize) -> Seats {
        Seats {
            most,
            all: RefCell::default(),
        }
    }

    /// Gives `stream` a place. If there is none left for `from`, or for
    /// anybody, the connection that was used longest ago loses its own.
    fn take(&self, from: IpAddr, stream: TcpStream) -> Rc<Seat> {
        let mut all = self.all.borrow_mut();
        let of = |s: &Rc<Seat>| s.from == from;
        for (most, mine) in [(EACH, true), (self.most, false)] {
            let those = || all.iter().enumerate().filter(|(_, s)| !mine || of(s));
            if those().count() >= most
                && let Some((at, _)) = those().min_by_key(|(_, s)| s.used.get())
            {
                all.swap_remove(at).gone.cancel();
            }
        }
        let seat = Rc::new(Seat {
            from,
            stream,
            used: Cell::new(Instant::now()),
            gone: CancellationToken::new(),
        });
        all.push(Rc::clone(&seat));
        seat
    }

    fn leave(&self, seat: &Rc<Seat>) {
        self.all.borrow_mut().retain(|s| !Rc::ptr_eq(s, seat));
    }
}

/// Where connections come in.
pub struct Listener {
    listener: TcpListener,
    tls: Option<ServerConfig>,
}

impl Listener {
    pub fn new(listener: TcpListener, tls: Option<ServerConfig>) -> Listener {
        Listener { listener, tls }
    }

    fn way(&self) -> Way {
        self.tls.as_ref().map_or(Way::Tcp, |_| Way::Tls)
    }

    /// Takes connections until the hub stops.
    pub async fn run(self, desk: Rc<Desk>, seats: Rc<Seats>) {
        let way = self.way();
        let mut incoming = self.listener.incoming();
        let mut failing = false;
        loop {
            let stream = match incoming.next().await {
                Ok(s) => s,
                Err(e) => {
                    if !std::mem::replace(&mut failing, true) {
                        eprintln!("wardeon-hub: cannot take the connection of a device: {e}");
                    }
                    kinetio::time::sleep(BREATHE).await;
                    continue;
                }
            };
            failing = false;
            let Ok(from) = stream.peer_addr().map(|a| a.ip()) else {
                continue;
            };
            if !desk.knows(from, way) {
                continue;
            }
            let wire = match self.tls.as_ref().map(Connection::server) {
                None => None,
                Some(Ok(c)) => Some(Box::new(c)),
                Some(Err(_)) => continue,
            };
            let seat = seats.take(from, stream);
            let (desk, seats) = (Rc::clone(&desk), Rc::clone(&seats));
            drop(kinetio::spawn(async move {
                let gone = seat.gone.clone();
                let read = pin!(read(&desk, &seat, way, wire));
                kinetio::future::select(read, pin!(gone.cancelled())).await;
                seats.leave(&seat);
            }));
        }
    }
}

/// Takes what comes over the connection in `seat` until it ends. Without
/// `wire` it is as it comes, and with it inside TLS.
async fn read(desk: &Desk, seat: &Seat, way: Way, mut wire: Option<Box<Connection>>) {
    let line = |l: &[u8], cut| {
        desk.line(seat.from, way, l, cut);
    };
    let mut buf = Vec::with_capacity(READ);
    let mut frames = Frames::new();
    let began = Instant::now();
    loop {
        desk.room().await;
        let begins = wire.as_ref().is_some_and(|w| w.is_handshaking());
        let bound = if begins {
            Some(HANDSHAKE.saturating_sub(began.elapsed()))
        } else {
            frames.waits().then_some(LINE)
        };
        let (got, back) = {
            let mut read = pin!(seat.stream.read(std::mem::take(&mut buf)));
            let soon = match bound {
                Some(t) => kinetio::time::timeout(t, read.as_mut()).await.ok(),
                None => None,
            };
            match soon {
                Some(r) => r,
                None if begins => return,
                None => {
                    // Not given up, or what comes this moment would be lost.
                    if bound.is_some() {
                        frames.end(line);
                    }
                    read.await
                }
            }
        };
        buf = back;
        if !got.is_ok_and(|n| n > 0) {
            break;
        }
        seat.used.set(Instant::now());
        if let Some(w) = &mut wire {
            let fine = w.read_tls(&buf).is_ok();
            let out = std::mem::take(w.outgoing());
            if !out.is_empty() {
                let sent = seat.stream.write_all(out);
                let sent = kinetio::time::timeout(HANDSHAKE, sent).await;
                if !sent.is_ok_and(|(r, _)| r.is_ok()) {
                    return;
                }
            }
            frames.take(w.plaintext(), line);
            w.plaintext().clear();
            if !fine || w.peer_closed() {
                break;
            }
        } else {
            frames.take(&buf, line);
        }
        buf.clear();
        // It may have been removed since.
        if !desk.still(seat.from) {
            return;
        }
    }
    frames.end(line);
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::io::Write as _;

    use super::*;
    use crate::syslog::desk::tests::{desk_of, fine, said};
    use crate::testing::Dir;

    /// While the store is behind, a connection is not read from, and its
    /// sender has to wait instead of losing lines.
    #[test]
    fn a_connection_waits_for_the_store_and_loses_nothing() {
        let dir = Dir::new();
        let (desk, mut held) = desk_of(&dir, &[("fw-1", "127.0.0.1")]);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let to = listener.local_addr().unwrap();
        // More than waits at once and than the system keeps for both.
        let (lines, size) = (20_000_u32, 1000);
        let sender = std::thread::spawn(move || {
            let mut c = std::net::TcpStream::connect(to).unwrap();
            for n in 0..lines {
                c.write_all(format!("{n:0>size$}\n").as_bytes()).unwrap();
            }
        });
        kinetio::block_on(async {
            let run = Listener::new(listener, None).run(Rc::clone(&desk), Rc::new(Seats::new(5)));
            let _run = kinetio::spawn(run);
            let (mut before, mut same) = (0, 0);
            while same < 20 {
                kinetio::time::sleep(Duration::from_millis(10)).await;
                let waits = desk.waits();
                same = if waits > 0 && waits == before {
                    same + 1
                } else {
                    0
                };
                before = waits;
            }
            assert!(!sender.is_finished(), "it has to wait");
            let store = kinetio::spawn(Rc::clone(&desk).store());
            let mut next = 0;
            while next < lines {
                let (b, reply) = held.next().await.unwrap();
                for line in said(&b).1 {
                    assert_eq!(line, format!("{next:0>size$}"));
                    next += 1;
                }
                let _ = reply.send((b, fine()));
            }
            desk.stop();
            store.await.unwrap();
        });
        sender.join().unwrap();
        assert_eq!((desk.waits(), desk.lost()), (0, 0));
    }
}
