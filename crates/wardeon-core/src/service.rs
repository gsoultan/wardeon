// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What Wardeon's programs tell the service manager that runs them.
//!
//! A unit of `Type=notify` counts as started once its program says so, so
//! `systemctl restart` fails in front of the person who made a mistake in
//! the settings, rather than succeed and leave the failure in the journal.

use std::io;

/// The exit code for settings that cannot work (`EX_CONFIG`). The units do
/// not start a program again that ended with it: nothing would be different.
pub const BAD_SETTINGS: u8 = 78;

/// Says that the program is up. Does nothing if it was not systemd that
/// started it.
///
/// # Errors
/// If systemd is waiting for this and cannot be told.
pub fn ready() -> io::Result<()> {
    match std::env::var_os("NOTIFY_SOCKET") {
        Some(to) if !to.is_empty() => tell(&to, b"READY=1"),
        _ => Ok(()),
    }
}

#[cfg(target_os = "linux")]
fn tell(to: &std::ffi::OsStr, what: &[u8]) -> io::Result<()> {
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let to = match to.as_bytes().split_first() {
        // In a namespace of its own, not on disk.
        Some((b'@', name)) => SocketAddr::from_abstract_name(name)?,
        _ => SocketAddr::from_pathname(to)?,
    };
    UnixDatagram::unbound()?.send_to_addr(what, &to).map(|_| ())
}

#[cfg(not(target_os = "linux"))]
fn tell(_: &std::ffi::OsStr, _: &[u8]) -> io::Result<()> {
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    use std::time::Duration;

    fn heard(on: &UnixDatagram) -> Vec<u8> {
        on.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0; 64];
        let n = on.recv(&mut buf).unwrap();
        buf.iter().take(n).copied().collect()
    }

    #[test]
    fn both_kinds_of_socket_hear_it() {
        let path = std::env::temp_dir().join(format!("wardeon-notify-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let on = UnixDatagram::bind(&path).unwrap();
        tell(path.as_os_str(), b"READY=1").unwrap();
        assert_eq!(heard(&on), b"READY=1");
        std::fs::remove_file(&path).unwrap();
        assert!(tell(path.as_os_str(), b"READY=1").is_err(), "nobody there");

        let name = format!("wardeon-notify-{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let on = UnixDatagram::bind_addr(&addr).unwrap();
        tell(format!("@{name}").as_ref(), b"READY=1").unwrap();
        assert_eq!(heard(&on), b"READY=1");
    }
}
