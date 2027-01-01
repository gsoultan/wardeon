// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! On Linux: systemd starts and stops it, and its unit reads the settings.

use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use kinetio::signal::{self, Signal, Signals};
use kinetio::sync::mpsc::{self, Sender};
use kinetio_http::grpc::Channel;
use wardeon_agent::inventory::{self, Host};
use wardeon_agent::say;
use wardeon_core::service;

use crate::Shared;
use crate::config::Config;
use crate::state::State;

/// What `--help` says of the commands there are only here.
pub const HELP: &str = "\
wardeon-agent update --undo   as root: puts back the version before the last update
";

/// Runs a command there is only on this system. `None` if `args` is none.
pub fn command(_: &[&str], _: fn() -> u8) -> Option<ExitCode> {
    None
}

/// Where a new version is that is to be installed: the units say.
pub fn fetched() -> PathBuf {
    PathBuf::new()
}

/// Where the agent puts one. The same.
pub fn updates() -> Option<PathBuf> {
    None
}

/// Whether what is kept for an update is to be believed: only root can change
/// it here.
///
/// # Errors
/// None.
pub fn may_update() -> io::Result<()> {
    Ok(())
}

/// Has systemd start the service that installs what is in `dir`.
///
/// # Errors
/// If the file it waits for cannot be written.
pub fn install(dir: &Path) -> io::Result<()> {
    wardeon_update::ask(dir)
}

/// The settings in a file that the agent reads by itself.
///
/// # Errors
/// If there is one and it cannot be used.
pub fn settings() -> io::Result<Vec<(String, String)>> {
    Ok(Vec::new())
}

/// What this host is called.
pub fn host_name() -> Option<String> {
    std::fs::read_to_string("/etc/hostname").ok()
}

/// Where the agent says how far it has read.
pub fn positions() -> PathBuf {
    "/var/lib/wardeon-agent/positions".into()
}

/// What is checked unless the settings say otherwise: how the host is set
/// up, the programs it runs, how it starts, and the ways to stay on it that
/// attackers use most. A part that is `*` is any one name.
pub fn integrity_paths() -> String {
    "/etc,/usr/bin,/usr/sbin,/usr/local/bin,/usr/local/sbin,/bin,/sbin,/boot,\
     /usr/lib/systemd/system,/root/.ssh,/home/*/.ssh,/var/spool/cron"
        .into()
}

/// What is in those and changes by itself.
pub fn integrity_skip() -> String {
    "/etc/adjtime,/etc/mtab,/etc/cups/subscriptions.conf,/boot/grub/grubenv".into()
}

/// The logs of Windows, which are not here, and what to leave out of them.
pub const EVENT_LOGS: &str = "";
pub const EVENT_SKIP: &str = "";

/// Reads them.
///
/// # Errors
/// None.
pub fn read_logs(_: &Arc<Shared>, _: &Config, _: &mut State) -> io::Result<()> {
    Ok(())
}

/// Begins to tell the hub what is on this host, if it is to. What is given
/// asks for all of it at once.
pub fn inventory(channel: &Channel, config: &Config) -> Option<Sender<()>> {
    let (ask, asked) = mpsc::channel(1);
    let (channel, name) = (channel.clone(), config.name.clone());
    config.inventory.then(|| {
        drop(kinetio::spawn(inventory::run(
            channel,
            name,
            Host::new("/".as_ref()),
            asked,
        )));
        ask
    })
}

/// To be called before any thread is started, so that a signal to stop
/// reaches the thread that listens for it and not one that ignores it.
///
/// # Errors
/// If the system refuses.
pub fn begin() -> io::Result<()> {
    signal::block(&[Signal::Interrupt, Signal::Terminate])
}

/// Has `stop` called when the agent is to stop.
///
/// # Errors
/// If nobody could say so.
pub fn on_stop(stop: impl Fn() + Send + Sync + 'static) -> io::Result<()> {
    std::thread::Builder::new()
        .name("wardeon-signals".into())
        .spawn(move || {
            let got = kinetio::try_block_on(async {
                Signals::new(&[Signal::Interrupt, Signal::Terminate])?
                    .recv()
                    .await
            });
            say!("stopping on {got:?}");
            stop();
        })
        .map(|_| ())
}

/// Says that the agent is up.
pub fn ready() {
    if let Err(e) = service::ready() {
        say!("cannot tell systemd that the agent is up: {e}");
    }
}

/// Does what is to be done now and then. Nothing, here.
pub fn tidy() {}

/// Why nobody can say when a file changes, if that is worth saying.
pub fn blind(why: io::ErrorKind) -> Option<String> {
    Some(format!(
        "this host cannot say when files change ({why}); looking at them ten times a second \
         instead. If it has too many watches, raise fs.inotify.max_user_watches and \
         fs.inotify.max_user_instances"
    ))
}
