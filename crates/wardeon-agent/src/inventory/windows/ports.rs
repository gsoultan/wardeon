// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who listens on this host for others to connect.

use std::collections::HashMap;
use std::io;

use wardeon_windows::network::Tables;
use wardeon_windows::process::Process;

use super::PORTS;
use super::body::Body;
use super::names::Names;
use super::processes::{KERNEL, KERNELS, service};
use super::sockets::{Socket, Sockets, TCP, UDP};

const MAX_PORTS: usize = 2_000;
/// The most sockets looked at.
const MAX_LOOKED: usize = 10_000;

/// What most services run in.
const SERVICES: &str = "svchost.exe";

/// Whose a socket is, and the program that has it.
type Who = (String, String);

/// Who listens, and who that is.
#[derive(Debug, Default)]
pub struct Ports {
    sockets: Sockets,
    tables: Tables,
    /// By the number of the program and when it made the socket. Another one
    /// may get that number later.
    known: HashMap<(u64, u64), Who>,
    room: Vec<u64>,
}

impl Ports {
    /// Looks again and writes who listens, if that changed or with `all`, when
    /// everybody is asked for anew. Says whether it did.
    ///
    /// # Errors
    /// If it cannot be read.
    pub fn write(&mut self, names: &mut Names, all: bool, to: &mut Body) -> io::Result<bool> {
        let Ports {
            sockets,
            tables,
            known,
            room,
        } = self;
        let told = sockets.look(all, |all| {
            all.clear();
            tables.listeners(|l| {
                if all.len() < MAX_LOOKED && l.port != 0 {
                    all.push(Socket {
                        transport: if l.tcp { TCP } else { UDP },
                        port: l.port,
                        address: l.address,
                        owner: l.pid.into(),
                        id: l.made.cast_unsigned(),
                    });
                }
            })
        })?;
        let Some(told) = told else {
            return Ok(false);
        };
        let mut now = HashMap::new();
        let mut items = Vec::new();
        for s in told {
            let key = (s.owner, s.id);
            let before = known.get(&key);
            // The program may have ended, and then it is who it was.
            let who = now
                .get(&key)
                .or(before.filter(|_| !all))
                .cloned()
                .or_else(|| ask(s.owner, names, room))
                .or_else(|| before.cloned());
            let Some(who) = who else { continue };
            now.insert(key, who.clone());
            items.push((s.transport, s.port, s.address, who));
        }
        *known = now;
        items.sort_unstable();
        items.dedup();
        for (transport, port, address, (user, program)) in &items {
            to.item(PORTS, MAX_PORTS, |p| {
                p.text(1, transport.as_bytes());
                p.text(2, address.to_string().as_bytes());
                p.number(3, (*port).into());
                p.text(4, user.as_bytes());
                p.text(5, program.as_bytes());
            });
        }
        Ok(true)
    }
}

/// Who the program `pid` is. None if there is none, and nothing in it if that
/// is not for everybody to know.
fn ask(pid: u64, names: &mut Names, room: &mut Vec<u64>) -> Option<Who> {
    let pid = u32::try_from(pid).ok()?;
    if pid == KERNEL {
        // It listens for the web server and for who wants files.
        return Some((KERNELS.to_owned(), "System".to_owned()));
    }
    if pid == 0 {
        // Windows does not say.
        return Some(Who::default());
    }
    let it = match Process::open(pid) {
        Ok(it) => it,
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => return None,
        Err(_) => return Some(Who::default()),
    };
    let user = it.owner().map(|s| names.of(&s)).unwrap_or_default();
    let file = it.program().unwrap_or_default();
    let mut program = file
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_default();
    if program.eq_ignore_ascii_case(SERVICES)
        && let Ok(command) = it.command(room)
        && let Some(service) = service(&command)
    {
        program = format!("{program} ({service})");
    }
    Some((user, program))
}
