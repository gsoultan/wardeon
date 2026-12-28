// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Once warm, building an event allocates nothing. Counted with a global
//! allocator, which is the only unsafe code in the workspace and exists
//! only in this test.

#![allow(unsafe_code, missing_docs, clippy::unwrap_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use wardeon_core::{Event, Limits, Severity, ecs};

struct Counting;

// Per thread, so tests running side by side do not count each other.
thread_local! {
    static ALLOCS: Cell<u64> = const { Cell::new(0) };
    static ON: Cell<bool> = const { Cell::new(false) };
}

fn count() {
    if ON.get() {
        ALLOCS.set(ALLOCS.get() + 1);
    }
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        count();
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        count();
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// Runs `f` a few times to warm up, then counts what 100 more runs allocate.
fn allocs(mut f: impl FnMut(usize)) -> u64 {
    for i in 0..5 {
        f(i);
    }
    ALLOCS.set(0);
    ON.set(true);
    for i in 5..105 {
        f(i);
    }
    ON.set(false);
    ALLOCS.get()
}

/// One sshd login line's worth of event, as a parser would fill it.
fn fill(e: &mut Event, i: usize) {
    let users = ["root", "admin", "deploy"];
    e.reset(i64::try_from(i).unwrap(), "sshd");
    e.set_message("Failed password for invalid user admin from 203.0.113.7 port 52144 ssh2");
    e.set_severity(Severity::Medium);
    e.push_field(ecs::SOURCE_IP, "203.0.113.7");
    e.push_field(
        ecs::USER_NAME,
        users.get(i % users.len()).copied().unwrap_or("root"),
    );
    e.push_field(ecs::EVENT_ACTION, "ssh_login");
    e.push_field(ecs::EVENT_OUTCOME, "failure");
    e.push_field(ecs::HOST_NAME, "web-01");
}

#[test]
fn a_reused_event_allocates_nothing_once_warm() {
    let mut e = Event::new(0, "", Limits::DEFAULT);
    let n = allocs(|i| fill(&mut e, i));
    assert_eq!(n, 0, "building a warm event allocated {n} times");
}

#[test]
fn an_event_at_every_limit_allocates_nothing_once_warm() {
    let limits = Limits::DEFAULT;
    let name = "n".repeat(limits.max_name_bytes);
    let value = "v".repeat(limits.max_value_bytes + 10);
    let message = "m".repeat(limits.max_message_bytes + 10);
    let mut e = Event::new(0, "", limits);
    let n = allocs(|i| {
        e.reset(i64::try_from(i).unwrap(), &name);
        e.set_message(&message);
        for _ in 0..=limits.max_fields {
            e.push_field(&name, &value);
        }
    });
    assert_eq!(n, 0, "a warm event at its limits allocated {n} times");
}
