// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A program that Windows starts and stops as a service.

use std::ffi::c_void;
use std::io;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};

use crate::check;
use crate::wide::wide;

/// How long Windows is told to wait for a start or a stop.
const PATIENCE: Duration = Duration::from_secs(20);

struct Service {
    name: Vec<u16>,
    /// What the service does. Gives the code it ends with.
    body: fn() -> u8,
}

static SERVICE: OnceLock<Service> = OnceLock::new();
/// What Windows knows this service by, once it runs.
static STATUS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static STOP: Mutex<Option<Box<dyn Fn() + Send>>> = Mutex::new(None);

/// Runs `body` as the service `name`, and returns once it has ended. Windows
/// starts the program again if it ends in any other way than by returning.
///
/// # Errors
/// If it was not Windows that started this program as a service.
pub fn run(name: &str, body: fn() -> u8) -> io::Result<()> {
    let name = wide(name)?;
    let service = SERVICE.get_or_init(|| Service { name, body });
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: service.name.as_ptr().cast_mut(),
            lpServiceProc: Some(main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the table ends with an empty entry, and it and the name are
    // there until this returns.
    check(unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) })
}

/// Says that the service is up. Does nothing in a program that is none.
pub fn ready() {
    tell(SERVICE_RUNNING, 0);
}

/// Has `stop` called when Windows wants the service to end, on another
/// thread.
pub fn on_stop(stop: impl Fn() + Send + 'static) {
    let mut to = STOP.lock().unwrap_or_else(PoisonError::into_inner);
    *to = Some(Box::new(stop));
}

fn tell(state: SERVICE_STATUS_CURRENT_STATE, code: u8) {
    let to = STATUS.load(Ordering::Acquire);
    if to.is_null() {
        return;
    }
    let waits = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: if code == 0 {
            NO_ERROR
        } else {
            ERROR_SERVICE_SPECIFIC_ERROR
        },
        dwServiceSpecificExitCode: code.into(),
        dwCheckPoint: 0,
        dwWaitHint: if waits {
            u32::try_from(PATIENCE.as_millis()).unwrap_or(0)
        } else {
            0
        },
    };
    // SAFETY: Windows gave `to` for this service, and it is good for as long
    // as the program runs. There is nothing to do if it is refused.
    unsafe { SetServiceStatus(to, &raw const status) };
}

unsafe extern "system" fn main(_: u32, _: *mut windows_sys::core::PWSTR) {
    let Some(service) = SERVICE.get() else {
        return;
    };
    // SAFETY: the name has a 0 at its end, and `control` is there for as long
    // as the program is and may be called on any thread.
    let status =
        unsafe { RegisterServiceCtrlHandlerExW(service.name.as_ptr(), Some(control), null()) };
    if status.is_null() {
        return;
    }
    STATUS.store(status, Ordering::Release);
    tell(SERVICE_START_PENDING, 0);
    let code = (service.body)();
    tell(SERVICE_STOPPED, code);
}

unsafe extern "system" fn control(what: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match what {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            tell(SERVICE_STOP_PENDING, 0);
            if let Some(stop) = &*STOP.lock().unwrap_or_else(PoisonError::into_inner) {
                stop();
            }
            NO_ERROR
        }
        // Windows remembers what it was told last.
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}
