// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The names of the calls people write audit rules about, where the audit
//! service does not add them itself.

/// As the kernel writes what machine it is.
const X86_64: &str = "c000003e";
const AARCH64: &str = "c00000b7";

/// A name, and its number on each of them; empty if it has none there.
const CALLS: &[(&str, &str, &str)] = &[
    ("open", "2", ""),
    ("connect", "42", "203"),
    ("accept", "43", "202"),
    ("sendto", "44", "206"),
    ("bind", "49", "200"),
    ("listen", "50", "201"),
    ("socket", "41", "198"),
    ("fork", "57", ""),
    ("execve", "59", "221"),
    ("execveat", "322", "281"),
    ("kill", "62", "129"),
    ("truncate", "76", "45"),
    ("rename", "82", ""),
    ("mkdir", "83", ""),
    ("rmdir", "84", ""),
    ("creat", "85", ""),
    ("link", "86", ""),
    ("unlink", "87", ""),
    ("symlink", "88", ""),
    ("chmod", "90", ""),
    ("fchmod", "91", "52"),
    ("chown", "92", ""),
    ("fchown", "93", "55"),
    ("ptrace", "101", "117"),
    ("setuid", "105", "146"),
    ("setgid", "106", "144"),
    ("setreuid", "113", "145"),
    ("setresuid", "117", "147"),
    ("personality", "135", "92"),
    ("settimeofday", "164", "170"),
    ("mount", "165", "40"),
    ("umount2", "166", "39"),
    ("sethostname", "170", "161"),
    ("setdomainname", "171", "162"),
    ("init_module", "175", "105"),
    ("delete_module", "176", "106"),
    ("setxattr", "188", "5"),
    ("clock_settime", "227", "112"),
    ("kexec_load", "246", "104"),
    ("openat", "257", "56"),
    ("mkdirat", "258", "34"),
    ("fchownat", "260", "54"),
    ("unlinkat", "263", "35"),
    ("renameat", "264", "38"),
    ("linkat", "265", "37"),
    ("symlinkat", "266", "36"),
    ("fchmodat", "268", "53"),
    ("process_vm_readv", "310", "270"),
    ("process_vm_writev", "311", "271"),
    ("finit_module", "313", "273"),
    ("renameat2", "316", "276"),
    ("memfd_create", "319", "279"),
    ("kexec_file_load", "320", "294"),
    ("bpf", "321", "280"),
    ("openat2", "437", "437"),
    ("fchmodat2", "452", "452"),
];

/// What the call `number` is on the machine `arch`, if that is known.
pub fn name(arch: &str, number: &str) -> Option<&'static str> {
    let on: fn(&(&'static str, &'static str, &'static str)) -> &'static str = match arch {
        X86_64 => |c| c.1,
        AARCH64 => |c| c.2,
        _ => return None,
    };
    let found = CALLS.iter().find(|c| !number.is_empty() && on(c) == number);
    found.map(|c| c.0)
}
