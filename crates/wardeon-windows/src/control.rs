// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A service as the one who installs and updates it sees it. What the
//! program is that runs as one is in [`service`](crate::service).

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_INVALID_LEVEL, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_NOT_ACTIVE,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW,
    QUERY_SERVICE_CONFIGW, QueryServiceConfigW, QueryServiceStatusEx, SC_ACTION, SC_ACTION_RESTART,
    SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CHANGE_CONFIG,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, SERVICE_CONTROL_STOP,
    SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    SERVICE_REQUIRED_PRIVILEGES_INFOW, SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS,
    SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED, StartServiceW,
};

use crate::check;
use crate::wide::wide;

/// How often a service that starts or stops is looked at.
const LOOK: Duration = Duration::from_millis(50);
/// The most Windows says of how a service is set up.
const MAX_CONFIG: usize = 8 * 1024;
/// How long Windows waits before it starts a service again that fell over,
/// the first times and every time after, and how long it has to run to begin
/// with the first again.
const AGAIN: [Duration; 3] = [
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(60),
];
const FORGET: Duration = Duration::from_secs(3600);
/// All that the system may do and a service can do without. Going through a
/// folder to one in it is what everybody may.
const PRIVILEGES: &str = "SeChangeNotifyPrivilege\0";

struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: it is open and ours, and nobody uses it after this.
        unsafe { CloseServiceHandle(self.0) };
    }
}

/// What a service does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// It runs, as the process with this number.
    Running(u32),
    /// It does not.
    Stopped,
    /// It starts or stops.
    Between,
}

/// A service of this host, for an administrator.
pub struct Service {
    name: String,
    handle: Handle,
}

impl Service {
    /// The service `name`, or `None` if there is none.
    ///
    /// # Errors
    /// If whoever asks is no administrator.
    pub fn open(name: &str) -> io::Result<Option<Service>> {
        // SAFETY: null stands for this host and for the services it has.
        let all = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        check((!all.is_null()).into())?;
        let (all, wanted) = (Handle(all), wide(name)?);
        let to = SERVICE_QUERY_STATUS
            | SERVICE_QUERY_CONFIG
            | SERVICE_CHANGE_CONFIG
            | SERVICE_START
            | SERVICE_STOP;
        // SAFETY: the handle is open, and the name has a 0 at its end.
        let handle = unsafe { OpenServiceW(all.0, wanted.as_ptr(), to) };
        match check((!handle.is_null()).into()) {
            Err(e) if is(&e, ERROR_SERVICE_DOES_NOT_EXIST) => Ok(None),
            Err(e) => Err(e),
            Ok(()) => Ok(Some(Service {
                name: name.to_owned(),
                handle: Handle(handle),
            })),
        }
    }

    /// What it does now.
    ///
    /// # Errors
    /// If Windows does not say, as after it was deleted.
    pub fn state(&self) -> io::Result<State> {
        let mut status = SERVICE_STATUS_PROCESS::default();
        let size = u32::try_from(size_of_val(&status)).unwrap_or(0);
        // SAFETY: the handle is open, and `status` is of the size and the
        // kind that is asked for.
        check(unsafe {
            QueryServiceStatusEx(
                self.handle.0,
                SC_STATUS_PROCESS_INFO,
                (&raw mut status).cast(),
                size,
                &mut 0,
            )
        })?;
        Ok(match status.dwCurrentState {
            SERVICE_RUNNING => State::Running(status.dwProcessId),
            SERVICE_STOPPED => State::Stopped,
            _ => State::Between,
        })
    }

    /// The program it runs.
    ///
    /// # Errors
    /// If Windows does not say.
    pub fn program(&self) -> io::Result<PathBuf> {
        // Numbers of 8 bytes, so that what is at its start is aligned.
        let mut room = vec![0_u64; MAX_CONFIG / 8];
        let size = u32::try_from(size_of_val(room.as_slice())).unwrap_or(0);
        let config: *mut QUERY_SERVICE_CONFIGW = room.as_mut_ptr().cast();
        // SAFETY: the handle is open, and there is room for `size` bytes.
        check(unsafe { QueryServiceConfigW(self.handle.0, config, size, &mut 0) })?;
        // SAFETY: the call above filled it in.
        let line = unsafe { (*config).lpBinaryPathName };
        if line.is_null() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let most = MAX_CONFIG / 2;
        // SAFETY: it points at a text in `room`, which a 0 ends.
        let line = unsafe {
            let long = (0..most).take_while(|i| *line.add(*i) != 0).count();
            std::slice::from_raw_parts(line, long)
        };
        Ok(program_in(&OsString::from_wide(line), Path::is_file))
    }

    /// Starts it unless it runs, and waits up to `wait` until it does.
    ///
    /// # Errors
    /// If it does not by then.
    pub fn start(&self, wait: Duration) -> io::Result<()> {
        // SAFETY: the handle is open, and it is given nothing more.
        match check(unsafe { StartServiceW(self.handle.0, 0, null()) }) {
            Err(e) if !is(&e, ERROR_SERVICE_ALREADY_RUNNING) => return Err(self.named(&e)),
            _ => {}
        }
        // One that ends at once is not waited for.
        self.wait(wait, |s| s != State::Between)?;
        match self.state()? {
            State::Running(_) => Ok(()),
            _ => Err(io::Error::other(format!("{} ended at once", self.name))),
        }
    }

    /// Stops it if it runs, and waits up to `wait` until it does no longer.
    ///
    /// # Errors
    /// If it still does then.
    pub fn stop(&self, wait: Duration) -> io::Result<()> {
        let mut status = SERVICE_STATUS::default();
        // SAFETY: the handle is open, and `status` is there for the answer.
        let asked = unsafe { ControlService(self.handle.0, SERVICE_CONTROL_STOP, &raw mut status) };
        match check(asked) {
            Err(e) if is(&e, ERROR_SERVICE_NOT_ACTIVE) => return Ok(()),
            // While it starts, or stops already, it takes nothing.
            Err(e) if self.state()? != State::Between => return Err(self.named(&e)),
            _ => {}
        }
        self.wait(wait, |s| s == State::Stopped)
    }

    fn wait(&self, wait: Duration, until: impl Fn(State) -> bool) -> io::Result<()> {
        let end = Instant::now() + wait;
        while !until(self.state()?) {
            if Instant::now() >= end {
                let why = format!("{} neither runs nor ends", self.name);
                return Err(io::Error::new(io::ErrorKind::TimedOut, why));
            }
            std::thread::sleep(LOOK);
        }
        Ok(())
    }

    /// Has Windows start it again when it falls over, each time a bit later,
    /// and run it without the rights of the system that it does not use.
    ///
    /// # Errors
    /// If Windows refuses.
    pub fn keep(&self) -> io::Result<()> {
        let millis = |d: Duration| u32::try_from(d.as_millis()).unwrap_or(u32::MAX);
        let mut again = AGAIN.map(|d| SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: millis(d),
        });
        let failed = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: u32::try_from(FORGET.as_secs()).unwrap_or(u32::MAX),
            lpRebootMsg: null_mut(),
            lpCommand: null_mut(),
            cActions: u32::try_from(again.len()).unwrap_or(0),
            lpsaActions: again.as_mut_ptr(),
        };
        // SAFETY: the handle is open, and `failed` and the actions it points
        // at are there until this returns, of the kind that is named.
        check(unsafe {
            let what = (&raw const failed).cast();
            ChangeServiceConfig2W(self.handle.0, SERVICE_CONFIG_FAILURE_ACTIONS, what)
        })?;
        // Each name ends with a 0, and the list with one more.
        let mut names: Vec<u16> = PRIVILEGES.encode_utf16().chain([0]).collect();
        let needs = SERVICE_REQUIRED_PRIVILEGES_INFOW {
            pmszRequiredPrivileges: names.as_mut_ptr(),
        };
        // SAFETY: as above, for `needs` and `names`.
        let fewer = check(unsafe {
            let what = (&raw const needs).cast();
            ChangeServiceConfig2W(self.handle.0, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, what)
        });
        match fewer {
            // Wine does not know of this. It runs with all of them, then.
            Err(e) if is(&e, ERROR_INVALID_LEVEL) => Ok(()),
            done => done,
        }
    }

    fn named(&self, e: &io::Error) -> io::Error {
        io::Error::new(e.kind(), format!("{}: {e}", self.name))
    }
}

fn is(e: &io::Error, code: u32) -> bool {
    e.raw_os_error() == Some(code.cast_signed())
}

/// The program in a command line, where `is_there` says what there is. As
/// Windows finds it: what is in quotes at the start, or else the shortest
/// beginning up to a space that is a program.
fn program_in(line: &OsStr, is_there: impl Fn(&Path) -> bool) -> PathBuf {
    let line: Vec<u16> = line.encode_wide().collect();
    let path = |letters: &[u16]| PathBuf::from(OsString::from_wide(letters));
    if let [quote, rest @ ..] = line.as_slice()
        && *quote == u16::from(b'"')
    {
        return path(rest.split(|c| c == quote).next().unwrap_or_default());
    }
    let space = u16::from(b' ');
    let ends = (0..=line.len()).filter(|i| line.get(*i).is_none_or(|c| *c == space));
    let found = ends
        .filter_map(|end| line.get(..end))
        .map(path)
        .find(|p| is_there(p));
    found.unwrap_or_else(|| path(line.split(|c| *c == space).next().unwrap_or_default()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_service_there_is_none_of_is_no_error() {
        assert!(Service::open("wardeon-no-such").unwrap().is_none());
    }

    #[test]
    fn the_program_is_told_from_what_it_is_given() {
        let there = [
            r"C:\Program Files\Wardeon\wardeon-agent.exe",
            r"C:\a b.exe",
            r"C:\a b.exe c.exe",
        ];
        let is_there = |p: &Path| there.iter().any(|t| Path::new(t) == p);
        let of = |line: &str| program_in(line.as_ref(), is_there).display().to_string();
        let [agent, short, _] = there;
        assert_eq!(of(&format!("\"{agent}\" service")), agent);
        assert_eq!(of(&format!("{agent} service")), agent);
        assert_eq!(of(agent), agent);
        assert_eq!(of(r"C:\a b.exe c.exe d"), short);
        assert_eq!(of(r"C:\gone\b.exe service"), r"C:\gone\b.exe");
        assert_eq!(of(""), "");
    }
}
