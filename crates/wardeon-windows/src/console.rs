// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A program that somebody runs by hand, and where it says what it does.

use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::Console::{
    CTRL_BREAK_EVENT, GenerateConsoleCtrlEvent, STD_ERROR_HANDLE, SetConsoleCtrlHandler,
    SetStdHandle,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::core::BOOL;

use crate::{Owned, check};

type Stop = Box<dyn Fn() + Send + Sync>;

static STOP: OnceLock<Stop> = OnceLock::new();

/// Has `stop` called when somebody presses Ctrl+C or closes the window,
/// instead of the program ending there and then. For one `stop` only.
///
/// # Errors
/// If there is one already, or Windows refuses.
pub fn on_stop(stop: impl Fn() + Send + Sync + 'static) -> io::Result<()> {
    if STOP.set(Box::new(stop)).is_err() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    // SAFETY: `asked` is there for as long as the program is, and may be
    // called on any thread.
    check(unsafe { SetConsoleCtrlHandler(Some(asked), 1) })
}

unsafe extern "system" fn asked(_: u32) -> BOOL {
    if let Some(stop) = STOP.get() {
        stop();
    }
    1
}

/// Asks the program `pid` to stop, as Ctrl+C would. It must have been started
/// in a group of its own.
///
/// # Errors
/// If there is none.
pub fn ask_to_stop(pid: u32) -> io::Result<()> {
    // SAFETY: a call with two numbers.
    check(unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) })
}

/// How long the program `pid` has kept a processor busy.
///
/// # Errors
/// If there is none, or it may not be looked at.
pub fn busy(pid: u32) -> io::Result<Duration> {
    // SAFETY: a call with numbers.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    let process = Owned(process);
    let [mut made, mut ended, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: the process is open, and each of these is ours to write to.
    check(unsafe {
        GetProcessTimes(
            process.0,
            &raw mut made,
            &raw mut ended,
            &raw mut kernel,
            &raw mut user,
        )
    })?;
    // Each in steps of 100 ns.
    let steps = [kernel, user]
        .iter()
        .map(|t| u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime))
        .fold(0, u64::saturating_add);
    Ok(Duration::from_nanos(steps.saturating_mul(100)))
}

/// What was given to [`say_in`], the last one first.
static SAID_IN: Mutex<[Option<File>; 2]> = Mutex::new([None, None]);

/// Has what the program says from now on (`eprintln!`) written to `file`. A
/// service has nowhere else to say it.
///
/// # Errors
/// If Windows refuses.
pub fn say_in(file: File) -> io::Result<()> {
    let mut files = SAID_IN.lock().unwrap_or_else(PoisonError::into_inner);
    // SAFETY: the handle is open, and stays so until after another one has
    // taken its place.
    check(unsafe { SetStdHandle(STD_ERROR_HANDLE, file.as_raw_handle()) })?;
    let [now, before] = &mut *files;
    // Not closed yet: another thread may be about to write to it.
    *before = now.replace(file);
    Ok(())
}
