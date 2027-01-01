// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The machine this computer is.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    DISK_GEOMETRY_EX, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_STORAGE_QUERY_PROPERTY,
    PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
    StorageDeviceProperty,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemFirmwareTable, GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX, RSMB,
};

use crate::check;

/// The most bytes of the table of a machine.
const MAX_TABLE: u32 = 1024 * 1024;

/// How many bytes of memory there are.
///
/// # Errors
/// If Windows does not say.
pub fn memory() -> io::Result<u64> {
    let mut memory = MEMORYSTATUSEX {
        dwLength: u32::try_from(size_of::<MEMORYSTATUSEX>()).unwrap_or(0),
        ..MEMORYSTATUSEX::default()
    };
    // SAFETY: it says how large it is, and is ours to write to.
    check(unsafe { GlobalMemoryStatusEx(&raw mut memory) })?;
    Ok(memory.ullTotalPhys)
}

/// How long this computer has been up.
#[must_use]
pub fn up() -> Duration {
    // SAFETY: a call with nothing.
    Duration::from_millis(unsafe { GetTickCount64() })
}

/// What its maker wrote down about it, as the standard for that (SMBIOS) has
/// it, after eight bytes of Windows' own. Nothing if there is no such table.
#[must_use]
pub fn table() -> Vec<u8> {
    // SAFETY: without room it only says how much is needed.
    let size = unsafe { GetSystemFirmwareTable(RSMB, 0, null_mut(), 0) };
    if size == 0 || size > MAX_TABLE {
        return Vec::new();
    }
    let mut table = vec![0; size as usize];
    // SAFETY: there is room for so many bytes.
    let used = unsafe { GetSystemFirmwareTable(RSMB, 0, table.as_mut_ptr(), size) };
    table.truncate(used.min(size) as usize);
    table
}

/// A disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disk {
    /// What its maker calls it.
    pub model: String,
    /// How much it holds.
    pub bytes: u64,
}

/// Has the device at `of` answer `question` into `room`. Says how many bytes
/// it wrote.
///
/// # Safety
/// `input` is null, or what belongs to that question is there.
unsafe fn ask(
    of: &File,
    question: u32,
    input: *const STORAGE_PROPERTY_QUERY,
    room: &mut [u64],
) -> io::Result<usize> {
    let size = if input.is_null() {
        0
    } else {
        size_of::<STORAGE_PROPERTY_QUERY>()
    };
    let mut used = 0;
    // SAFETY: the device is open for as long as `of` is borrowed, and each
    // place has as many bytes as is said.
    check(unsafe {
        DeviceIoControl(
            of.as_raw_handle(),
            question,
            input.cast::<c_void>(),
            u32::try_from(size).unwrap_or(0),
            room.as_mut_ptr().cast(),
            u32::try_from(size_of_val(room)).unwrap_or(0),
            &raw mut used,
            null_mut(),
        )
    })?;
    Ok((used as usize).min(size_of_val(room)))
}

/// The disk with the number `n`. Nothing of what is on it is read.
///
/// # Errors
/// If there is none.
pub fn disk(n: u32) -> io::Result<Disk> {
    let disk = OpenOptions::new()
        .access_mode(0)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(format!(r"\\.\PhysicalDrive{n}"))?;
    // Of numbers, because both answers begin with some.
    let mut room = [0u64; 128];
    // SAFETY: that question has nothing with it.
    let used = unsafe { ask(&disk, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, null(), &mut room) }?;
    if used < size_of::<DISK_GEOMETRY_EX>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: the answer is one of these, and made of numbers.
    let bytes = unsafe { (*room.as_ptr().cast::<DISK_GEOMETRY_EX>()).DiskSize };
    let which = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    // SAFETY: this belongs to it.
    let used = unsafe {
        ask(
            &disk,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &raw const which,
            &mut room,
        )
    };
    let model = match used {
        // SAFETY: as much was written.
        Ok(used) if used >= size_of::<STORAGE_DEVICE_DESCRIPTOR>() => unsafe { model(&room, used) },
        _ => String::new(),
    };
    Ok(Disk {
        model,
        bytes: u64::try_from(bytes).unwrap_or(0),
    })
}

/// Who made a disk and what they call it, of the answer in the first `used`
/// bytes of `room`.
///
/// # Safety
/// There are as many, and at least as in the structure it begins with.
unsafe fn model(room: &[u64], used: usize) -> String {
    let start = room.as_ptr();
    // SAFETY: that is there. Only numbers are read of it.
    let (vendor, product) = unsafe {
        let d = start.cast::<STORAGE_DEVICE_DESCRIPTOR>();
        ((*d).VendorIdOffset, (*d).ProductIdOffset)
    };
    // SAFETY: as many are there, and any bytes are some.
    let all = unsafe { std::slice::from_raw_parts(start.cast::<u8>(), used) };
    let text = |at: u32| {
        // 0 if it does not say.
        let text = all.get(at as usize..).filter(|_| at != 0)?;
        let text = text.split(|b| *b == 0).next()?;
        Some(String::from_utf8_lossy(text).trim().to_owned())
    };
    let both = [vendor, product].map(|at| text(at).unwrap_or_default());
    both.join(" ").trim().to_owned()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn this_computer_is_a_machine() {
        assert!(memory().unwrap() > 64 << 20);
        assert!(up() > Duration::ZERO && up() < Duration::from_secs(100 * 365 * 86_400));
        if crate::eventlog::is_wine() {
            return;
        }
        let table = table();
        assert!(table.len() > 100, "{}", table.len());
        let first = disk(0).unwrap();
        assert!(
            first.bytes > 1 << 30 && !first.model.is_empty(),
            "{first:?}"
        );
        assert!(disk(1000).is_err());
    }

    #[test]
    fn the_name_of_a_disk_is_where_it_says() {
        let mut room = [0u64; 16];
        // SAFETY: one fits in there.
        let d = unsafe { &mut *room.as_mut_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>() };
        (d.VendorIdOffset, d.ProductIdOffset) = (64, 200);
        let bytes: [u8; 8] = *b"  ACME\0\0";
        if let Some(r) = room.get_mut(8) {
            *r = u64::from_ne_bytes(bytes);
        }
        // SAFETY: as many are there.
        assert_eq!(unsafe { model(&room, 128) }, "ACME");
        // SAFETY: as above.
        assert_eq!(unsafe { model(&room, 60) }, "");
    }
}
