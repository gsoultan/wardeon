// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What runs on this computer.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessCommandLineInformation,
};
use windows_sys::Win32::Foundation::{
    ERROR_NO_MORE_FILES, FILETIME, INVALID_HANDLE_VALUE, RtlNtStatusToDosError, UNICODE_STRING,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, IsProcessCritical, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess,
    WaitForSingleObject,
};

use crate::account::{self, Sid};
use crate::wide::narrow;
use crate::{Owned, check, nanos};

/// The most bytes of a program with its arguments, and of what says how many
/// there are.
const MAX_COMMAND: usize = 64 * 1024 + 16;

/// A program that runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Running {
    /// Its number.
    pub pid: u32,
    /// The number of the one that started it, which may be gone.
    pub parent: u32,
    /// The name of its file.
    pub name: String,
}

/// Gives `each` program that runs, until it says no. What is no program but
/// stands for a processor that has nothing to do is not one of them.
///
/// # Errors
/// If they cannot be listed.
pub fn all(mut each: impl FnMut(Running) -> bool) -> io::Result<()> {
    // SAFETY: a call with two numbers.
    let list = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if list == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let list = Owned(list);
    let mut one = PROCESSENTRY32W {
        dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(0),
        ..PROCESSENTRY32W::default()
    };
    // SAFETY: the list is open, and `one` says how large it is.
    let mut next = check(unsafe { Process32FirstW(list.0, &raw mut one) });
    loop {
        match next {
            Err(e) if e.raw_os_error() == Some(ERROR_NO_MORE_FILES.cast_signed()) => return Ok(()),
            next => next?,
        }
        let running = Running {
            pid: one.th32ProcessID,
            parent: one.th32ParentProcessID,
            name: narrow(&one.szExeFile).to_string_lossy().into_owned(),
        };
        if running.pid != 0 && !each(running) {
            return Ok(());
        }
        // SAFETY: as above.
        next = check(unsafe { Process32NextW(list.0, &raw mut one) });
    }
}

/// A program that is looked at. Its number belongs to no other one for as long
/// as this is kept.
pub struct Process(Owned);

impl Process {
    /// The one with the number `pid`.
    ///
    /// # Errors
    /// If there is none, or it may not be looked at.
    pub fn open(pid: u32) -> io::Result<Process> {
        Process::with(PROCESS_QUERY_LIMITED_INFORMATION, pid)
    }

    /// The same, to be ended.
    ///
    /// # Errors
    /// If there is none, or it may not be.
    pub fn to_end(pid: u32) -> io::Result<Process> {
        let rights = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE;
        Process::with(rights, pid)
    }

    fn with(rights: u32, pid: u32) -> io::Result<Process> {
        // SAFETY: a call with numbers.
        let process = unsafe { OpenProcess(rights, 0, pid) };
        if process.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Process(Owned(process)))
    }

    /// Whether Windows stops when it does.
    ///
    /// # Errors
    /// If Windows does not say.
    pub fn is_critical(&self) -> io::Result<bool> {
        let mut is = 0;
        // SAFETY: the process is open, and `is` is ours to write to.
        check(unsafe { IsProcessCritical(self.0.0, &raw mut is) })?;
        Ok(is != 0)
    }

    /// Ends it, and waits for that for as long as `wait`. Says whether it
    /// has ended. Only of one [to be ended](Process::to_end).
    ///
    /// # Errors
    /// If it may not be, or Windows does not say.
    pub fn end(&self, wait: Duration) -> io::Result<bool> {
        // SAFETY: the process is open.
        let told = check(unsafe { TerminateProcess(self.0.0, 1) });
        let wait = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX - 1);
        // One that had ended by itself cannot be told to.
        let wait = if told.is_ok() { wait } else { 0 };
        // SAFETY: as above.
        match unsafe { WaitForSingleObject(self.0.0, wait) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => told.map(|()| false),
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// When it was started, in nanoseconds since 1970, and how long it has
    /// kept a processor busy.
    ///
    /// # Errors
    /// If Windows does not say.
    pub fn times(&self) -> io::Result<(i64, Duration)> {
        let [mut made, mut ended, mut kernel, mut user] = [FILETIME::default(); 4];
        // SAFETY: the process is open, and each of these is ours to write to.
        check(unsafe {
            GetProcessTimes(
                self.0.0,
                &raw mut made,
                &raw mut ended,
                &raw mut kernel,
                &raw mut user,
            )
        })?;
        let [made, kernel, user] = [made, kernel, user]
            .map(|t| u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime));
        // Each in steps of 100 ns.
        let busy = kernel.saturating_add(user).saturating_mul(100);
        Ok((nanos(made.cast_signed()), Duration::from_nanos(busy)))
    }

    /// Whose it is.
    ///
    /// # Errors
    /// If that may not be known.
    pub fn owner(&self) -> io::Result<Sid> {
        // SAFETY: the process is open.
        unsafe { account::owner(self.0.0) }
    }

    /// The file it was started from.
    ///
    /// # Errors
    /// If there is none, as for what is in the kernel.
    pub fn program(&self) -> io::Result<PathBuf> {
        let mut path = [0u16; 1024];
        let mut len = 1024;
        // SAFETY: the process is open, and there is room for `len` letters.
        check(unsafe { QueryFullProcessImageNameW(self.0.0, 0, path.as_mut_ptr(), &raw mut len) })?;
        Ok(narrow(path.get(..len as usize).unwrap_or_default()).into())
    }

    /// What it was started with: its name and its arguments, as whoever did
    /// wrote them. `room` is what that is read into.
    ///
    /// # Errors
    /// If Windows does not say, or it is longer than any can be.
    pub fn command(&self, room: &mut Vec<u64>) -> io::Result<String> {
        // Of numbers because the first thing in it has an address.
        room.resize(MAX_COMMAND / size_of::<u64>(), 0);
        let size = size_of_val(room.as_slice());
        let mut used = 0;
        // SAFETY: the process is open, and there is as much room as is said.
        let code = unsafe {
            NtQueryInformationProcess(
                self.0.0,
                ProcessCommandLineInformation,
                room.as_mut_ptr().cast(),
                u32::try_from(size).unwrap_or(0),
                &raw mut used,
            )
        };
        if code < 0 {
            // SAFETY: a call with a number.
            let code = unsafe { RtlNtStatusToDosError(code) };
            return Err(io::Error::from_raw_os_error(code.cast_signed()));
        }
        // SAFETY: it begins with one of these, and any bytes would be one.
        let text = unsafe { *room.as_ptr().cast::<UNICODE_STRING>() };
        // Where the letters are is believed only if they are all in there.
        let (start, at) = (room.as_ptr().addr(), text.Buffer.addr());
        let (from, len) = (at.wrapping_sub(start), usize::from(text.Length));
        if len == 0 {
            return Ok(String::new());
        }
        if at < start || from % 2 != 0 || from.saturating_add(len) > size {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: that was just looked at.
        let letters = unsafe {
            std::slice::from_raw_parts(room.as_ptr().byte_add(from).cast::<u16>(), len / 2)
        };
        Ok(String::from_utf16_lossy(letters))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn this_program_runs() {
        let (me, mut found) = (std::process::id(), None);
        let mut seen = 0;
        all(|p| {
            seen += 1;
            assert_ne!(p.pid, 0);
            if p.pid == me {
                found = Some(p);
            }
            true
        })
        .unwrap();
        let file = std::env::current_exe().unwrap();
        let name = file.file_name().unwrap().to_str().unwrap().to_owned();
        assert_eq!(found.unwrap().name, name);
        assert!(seen > 1);
        let mut given = 0;
        all(|_| {
            given += 1;
            false
        })
        .unwrap();
        assert_eq!(given, 1);

        let it = Process::open(me).unwrap();
        assert_eq!(it.program().unwrap().file_name().unwrap(), name.as_str());
        let (started, busy) = it.times().unwrap();
        let now = std::time::SystemTime::now();
        let now = now.duration_since(std::time::UNIX_EPOCH).unwrap();
        let age = i64::try_from(now.as_nanos()).unwrap() - started;
        assert!((0..600_000_000_000).contains(&age), "{age}");
        assert!(busy < Duration::from_secs(600));
        assert!(Process::open(3).is_err());
    }

    #[test]
    fn a_program_is_ended_once() {
        let mut child = std::process::Command::new("cmd")
            .args(["/d", "/c", "pause"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let it = Process::to_end(child.id()).unwrap();
        // Only to look at, it cannot be.
        let looks = Process::open(child.id()).unwrap();
        assert!(looks.end(Duration::ZERO).is_err());
        assert!(child.try_wait().unwrap().is_none());
        if !crate::eventlog::is_wine() {
            assert!(!it.is_critical().unwrap());
        }
        assert!(it.end(Duration::from_secs(10)).unwrap());
        assert!(child.try_wait().unwrap().is_some());
        assert!(it.end(Duration::from_secs(10)).unwrap());
    }

    #[test]
    fn a_program_has_the_arguments_it_was_given() {
        let long = "ä".repeat(8000);
        let mut child = std::process::Command::new("cmd")
            .args(["/d", "/c", "pause", &long])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut room = Vec::new();
        let it = Process::open(child.id()).unwrap();
        let command = it.command(&mut room);
        drop(child.stdin.take());
        let _ = child.kill();
        child.wait().unwrap();
        if crate::eventlog::is_wine() {
            return;
        }
        let command = command.unwrap();
        assert!(command.contains(" /d /c pause "), "{command:.80}");
        assert!(command.ends_with(&long));
    }
}
