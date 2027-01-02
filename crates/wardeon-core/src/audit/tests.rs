// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;

/// What Ubuntu 24.04 wrote, with ^ for the byte before the names. Somebody
/// called `eve` ran a command with text in it.
const SHELL: &str = r#"type=SYSCALL msg=audit(1798852887.405:177): arch=c000003e syscall=59 success=yes exit=0 a0=5ba576c46d60 a1=5ba576c46ce0 a2=5ba576c468c0 a3=5ba576c46c10 items=2 ppid=2952 pid=3167 auid=1000 uid=0 gid=1000 euid=0 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts1 ses=26 comm="bash" exe="/usr/bin/bash" subj=unconfined key="wardeon-command"^ARCH=x86_64 SYSCALL=execve AUID="eve" UID="root" GID="root" EUID="root"
type=EXECVE msg=audit(1798852887.405:177): argc=4 a0="bash" a1="-c" a2=6563686F202274776F20776F72647322207C20747220612D7A20412D5A a3="beef"
type=CWD msg=audit(1798852887.405:177): cwd="/home/eve"
type=PATH msg=audit(1798852887.405:177): item=0 name="/usr/bin/bash" inode=1314 dev=fd:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0^OUID="root" OGID="root"
type=PATH msg=audit(1798852887.405:177): item=1 name="/lib64/ld-linux-x86-64.so.2" inode=3458 dev=fd:01 mode=0100755 nametype=NORMAL^OUID="root" OGID="root"
type=PROCTITLE msg=audit(1798852887.405:177): proctitle=62617368002D63"#;

const CHMOD: &str = r#"type=SYSCALL msg=audit(1798852888.708:193): arch=c000003e syscall=268 success=no exit=-1 a0=ffffff9c a1=5917c20ce310 a2=9b4 a3=0 items=1 ppid=2952 pid=3174 auid=4294967295 uid=33 gid=33 euid=33 tty=(none) ses=4294967295 comm="chmod" exe="/usr/bin/chmod" subj=unconfined key=77617264656F6E2D736574756964016F74686572
type=CWD msg=audit(1798852888.708:193): cwd="/"
type=PATH msg=audit(1798852888.708:193): item=0 name="/tmp/" inode=1 nametype=PARENT
type=PATH msg=audit(1798852888.708:193): item=1 name=2F746D702F6120C3A9 inode=2 nametype=NORMAL
type=PROCTITLE msg=audit(1798852888.708:193): proctitle=63686D6F6400752B73002F746D702F61"#;

fn reader(skip: &[&str]) -> Reader {
    let skip: Vec<String> = skip.iter().map(|s| (*s).to_owned()).collect();
    Reader::new("web-01", &skip, Limits::DEFAULT)
}

fn all(r: &mut Reader, text: &str) -> Vec<Event> {
    let mut out = Vec::new();
    for l in text.lines() {
        r.line(l.replace('^', "\u{1d}").as_bytes(), false, |e| {
            out.push(e.clone());
        });
    }
    out
}

fn has(e: &Event, want: &[(&str, &str)]) {
    for (name, value) in want {
        assert_eq!(e.field(name), Some(*value), "{name} of {e:?}");
    }
}

#[test]
fn a_command_says_who_ran_it_and_as_whom() {
    let mut r = reader(&[]);
    let got = all(&mut r, SHELL);
    assert_eq!(got.len(), 1);
    let e = &got[0];
    let line = r#"bash -c echo "two words" | tr a-z A-Z beef"#;
    assert_eq!(e.source(), source::AUDIT);
    assert_eq!(e.message(), format!("eve as root ran {line}"));
    assert_eq!(e.time_unix_nanos(), 1_798_852_887_405_000_000);
    assert_eq!((e.lost(), e.severity()), (0, Severity::Info));
    has(
        e,
        &[
            (ecs::HOST_NAME, "web-01"),
            (ecs::EVENT_ACTION, "executed"),
            (ecs::EVENT_OUTCOME, "success"),
            (ecs::USER_NAME, "root"),
            (ecs::USER_ID, "0"),
            (LOGIN_NAME, "eve"),
            (LOGIN_ID, "1000"),
            (ecs::PROCESS_PID, "3167"),
            (ecs::PARENT_PID, "2952"),
            (ecs::PROCESS_NAME, "bash"),
            (ecs::PROCESS_EXECUTABLE, "/usr/bin/bash"),
            (ecs::PROCESS_COMMAND_LINE, line),
            (ecs::PROCESS_WORKING_DIRECTORY, "/home/eve"),
            ("auditd.session", "26"),
            ("auditd.data.tty", "pts1"),
            ("auditd.data.key", "wardeon-command"),
            ("auditd.data.syscall", "execve"),
            ("auditd.data.a0", "bash"),
            // In quotes, so it is what was typed and no digits.
            ("auditd.data.a3", "beef"),
            ("auditd.data.name", "/usr/bin/bash"),
        ],
    );
    let types: Vec<_> = e
        .fields()
        .filter(|(n, _)| *n == TYPE)
        .map(|f| f.1)
        .collect();
    assert_eq!(types, ["SYSCALL", "EXECVE", "PATH"]);
    // The program is no file the event is about.
    assert_eq!(e.field(ecs::FILE_PATH), None);
    assert!(!r.is_open());
}

/// As older systems write it, where nobody adds names.
#[test]
fn a_call_that_was_refused_names_the_file_and_the_account_by_number() {
    let got = all(&mut reader(&[]), CHMOD);
    let e = &got[0];
    let said = "33 called fchmodat from /usr/bin/chmod: /tmp/a é (refused)";
    assert_eq!(e.message(), said);
    assert_eq!(e.severity(), Severity::Low);
    has(
        e,
        &[
            (ecs::EVENT_ACTION, "fchmodat"),
            (ecs::EVENT_OUTCOME, "failure"),
            (ecs::FILE_PATH, "/tmp/a é"),
            ("auditd.data.exit", "-1"),
            ("auditd.data.a2", "9b4"),
            ("process.title", "chmod u+s /tmp/a"),
        ],
    );
    let keys: Vec<_> = e
        .fields()
        .filter(|(n, _)| *n == "auditd.data.key")
        .collect();
    let want = ["wardeon-setuid", "other"].map(|v| ("auditd.data.key", v));
    assert_eq!(keys, want);
    for none in [
        LOGIN_ID,
        LOGIN_NAME,
        ecs::USER_NAME,
        "auditd.session",
        "auditd.data.tty",
    ] {
        assert_eq!(e.field(none), None, "{none}");
    }
}

#[test]
fn lines_of_two_events_that_are_mixed_make_two_events() {
    let (a, b): (Vec<_>, Vec<_>) = (SHELL.lines().collect(), CHMOD.lines().collect());
    let mut mixed = String::new();
    for i in 0..a.len() {
        for l in [a.get(i), b.get(i)].into_iter().flatten() {
            mixed.push_str(l);
            mixed.push('\n');
        }
    }
    let got = all(&mut reader(&[]), &mixed);
    let mut alone = all(&mut reader(&[]), CHMOD);
    alone.extend(all(&mut reader(&[]), SHELL));
    assert_eq!(got, alone);
}

#[test]
fn an_argument_in_parts_is_whole_again_and_a_long_line_is_cut() {
    let head = SHELL.lines().next().unwrap();
    let id = "msg=audit(1798852887.405:177):";
    let part = "78".repeat(3000);
    let text = format!(
        "{head}\ntype=EXECVE {id} argc=3 a0=\"true\" a1_len=12000 a1[0]={part}\n\
         type=EXECVE {id}  a1[1]=79{part} a2=\"last\"\ntype=PROCTITLE {id} proctitle=74"
    );
    let got = all(&mut reader(&[]), &text);
    let line = got[0].field(ecs::PROCESS_COMMAND_LINE).unwrap();
    assert_eq!(line.len(), Limits::DEFAULT.max_value_bytes);
    assert!(line.starts_with("true xxx") && line.find('y') == Some(5 + 3000));
    assert_eq!(got[0].lost(), 1);
    // What comes after it is still there.
    has(&got[0], &[("auditd.data.a2", "last")]);
    assert_eq!(got[0].field("auditd.data.a1").unwrap().len(), 3000);
}

/// A program is free to call itself what it likes.
#[test]
fn what_a_program_chose_does_not_pass_for_anything_else() {
    let id = "msg=audit(1.000:1):";
    let text = format!(
        "type=SYSCALL {id} arch=c000003e syscall=59 success=yes exit=0 pid=7 auid=1000 uid=1000 \
         euid=1000 comm=\"msg='\" exe=\"/tmp/uid=0,msg='x\" key=\"k\"\n\
         type=EXECVE {id} argc=2 a0=\"euid=0\" a1=61207569643D3020747970653D434F4E4649475F4348414E4745\n\
         type=PROCTITLE {id} proctitle=61"
    );
    let got = all(&mut reader(&[]), &text);
    assert_eq!(got.len(), 1);
    has(
        &got[0],
        &[
            (ecs::USER_ID, "1000"),
            (ecs::PROCESS_NAME, "msg='"),
            (ecs::PROCESS_EXECUTABLE, "/tmp/uid=0,msg='x"),
            (
                ecs::PROCESS_COMMAND_LINE,
                "euid=0 a uid=0 type=CONFIG_CHANGE",
            ),
        ],
    );
}

#[test]
fn a_change_to_what_is_recorded_says_which() {
    let id = "msg=audit(1.000:1):";
    let text = format!(
        "type=CONFIG_CHANGE {id} auid=1000 ses=26 op=remove_rule key=\"mine\" list=4 res=1^AUID=\"eve\"\n\
         type=SYSCALL {id} arch=c000003e syscall=44 success=yes pid=7 auid=1000 uid=0 \
         exe=\"/usr/sbin/auditctl\" key=(null)^SYSCALL=sendto AUID=\"eve\" UID=\"root\"\n\
         type=PROCTITLE {id} proctitle=617564697463746C002D44"
    );
    let got = all(&mut reader(&[]), &text);
    let said =
        "eve as root changed what the audit records with /usr/sbin/auditctl: remove_rule mine";
    assert_eq!(got[0].message(), said);
}

#[test]
fn what_a_program_reports_is_an_event_at_once() {
    let login = "type=USER_LOGIN msg=audit(1.500:9): pid=90 uid=0 auid=4294967295 \
                 ses=4294967295 subj=unconfined msg='op=login acct=\"ev il\" exe=\"/usr/sbin/sshd\" \
                 hostname=? addr=203.0.113.9 terminal=ssh res=failed'^UID=\"root\" AUID=\"unset\"";
    let mut r = reader(&[]);
    let got = all(&mut r, login);
    assert!(!r.is_open());
    let e = &got[0];
    assert!(e.message().starts_with("USER_LOGIN: pid=90 uid=0"));
    assert_eq!(e.severity(), Severity::Low);
    has(
        e,
        &[
            (ecs::EVENT_ACTION, "user_login"),
            (ecs::EVENT_OUTCOME, "failure"),
            (ecs::USER_NAME, "ev il"),
            (ecs::SOURCE_IP, "203.0.113.9"),
            (ecs::PROCESS_EXECUTABLE, "/usr/sbin/sshd"),
            ("auditd.data.op", "login"),
            ("auditd.data.terminal", "ssh"),
        ],
    );
    assert_eq!(e.fields().filter(|(n, _)| *n == ecs::USER_NAME).count(), 1);
    // Number 0 was who wrote it and not whom it is about.
    assert_eq!(e.field(ecs::USER_ID), None);
}

#[test]
fn a_change_of_the_audit_itself_and_a_denial_are_told() {
    let mut r = reader(&[]);
    let text = "type=CONFIG_CHANGE msg=audit(2.000:4): op=set audit_enabled=0 old=1 auid=1000 \
                ses=26 subj=unconfined res=1^AUID=\"eve\"\n\
                type=AVC msg=audit(3.000:5): apparmor=\"DENIED\" operation=\"open\" class=\"file\" \
                profile=\"/usr/sbin/mysqld\" name=\"/etc/shadow\" pid=9 comm=\"mysqld\" \
                requested_mask=\"r\" denied_mask=\"r\"";
    assert!(all(&mut r, text).is_empty());
    assert!(r.is_open());
    let mut got = Vec::new();
    r.flush(|e| got.push(e.clone()));
    assert!(!r.is_open());
    // The one that is here longest is first.
    has(
        &got[0],
        &[
            (ecs::EVENT_ACTION, "config_change"),
            (ecs::EVENT_OUTCOME, "success"),
            ("auditd.data.audit_enabled", "0"),
            (LOGIN_NAME, "eve"),
        ],
    );
    has(
        &got[1],
        &[
            (ecs::EVENT_ACTION, "denied"),
            (ecs::EVENT_OUTCOME, "failure"),
            (ecs::PROCESS_NAME, "mysqld"),
            (ecs::PROCESS_PID, "9"),
            ("auditd.data.name", "/etc/shadow"),
            ("auditd.data.profile", "/usr/sbin/mysqld"),
        ],
    );
}

#[test]
fn a_connection_says_where_to() {
    for (saddr, ip, port) in [
        ("02000050CB0071070000000000000000", "203.0.113.7", "80"),
        (
            "0A0001BB0000000020010DB80000000000000000000000070000000000000000",
            "2001:db8::7",
            "443",
        ),
    ] {
        let id = "msg=audit(1.000:1):";
        let text = format!(
            "type=SYSCALL {id} arch=c00000b7 syscall=203 success=yes pid=7 uid=0 euid=0 exe=\"/a\"\n\
             type=SOCKADDR {id} saddr={saddr}\ntype=PROCTITLE {id} proctitle=61"
        );
        let got = all(&mut reader(&[]), &text);
        assert_eq!(
            got[0].message(),
            format!("root connected to {ip} port {port} with /a")
        );
        has(
            &got[0],
            &[
                (ecs::EVENT_ACTION, "connected"),
                (ecs::DESTINATION_IP, ip),
                (ecs::DESTINATION_PORT, port),
            ],
        );
    }
    for none in [
        "",
        "02",
        "0100",
        "020000507F",
        "0A0001BB",
        "00000000000000000000",
    ] {
        assert_eq!(address(none), None, "{none}");
    }
}

#[test]
fn what_nobody_wants_is_left_out_whole() {
    let mut r = reader(&["USER_*", "EXECVE"]);
    let user = "type=USER_END msg=audit(1.000:3): pid=1 uid=0 msg='op=x res=success'\n\
                type=CRED_DISP msg=audit(1.000:4): pid=1 uid=0 msg='op=x res=success'";
    let got = all(&mut r, &format!("{SHELL}\n{user}"));
    assert_eq!(got.len(), 1);
    assert!(got[0].message().starts_with("CRED_DISP"));
    assert!(!r.is_open());
}

#[test]
fn events_that_never_end_are_bounded_and_none_is_lost() {
    let mut r = reader(&[]);
    let mut seen = Vec::new();
    let line = |n: usize| format!("type=CONFIG_CHANGE msg=audit(1.000:{n}): op=n{n} res=1");
    for n in 0..MAX_OPEN + 5 {
        r.line(line(n).as_bytes(), false, |e| {
            seen.push(e.field("auditd.data.op").unwrap().to_owned());
        });
    }
    assert_eq!(seen, ["n0", "n1", "n2", "n3", "n4"]);
    r.flush(|e| seen.push(e.field("auditd.data.op").unwrap().to_owned()));
    let want: Vec<_> = (0..MAX_OPEN + 5).map(|n| format!("n{n}")).collect();
    assert_eq!(seen, want);
    // One that waits is not forgotten while others come and go.
    r.line(line(1).as_bytes(), false, |_| {});
    let other = "type=USER_ERR msg=audit(1.000:2): pid=1 msg='op=x res=success'";
    let mut after = 0;
    while r.is_open() {
        r.line(other.as_bytes(), false, |_| {});
        after += 1;
    }
    assert_eq!(after, MAX_BETWEEN);
}

#[test]
fn what_is_no_record_is_nothing_and_breaks_nothing() {
    let mut r = reader(&[]);
    for l in [
        "",
        "type=",
        "type=SYSCALL",
        "type=SYSCALL msg=audit(",
        "type=SYSCALL msg=audit(1:2): a=b",
        "type=SYSCALL msg=audit(x.1:2): a=b",
        "type=SYSCALL msg=audit(99999999999999999.1:2): a=b",
        "eve said type=SYSCALL msg=audit(1.0:2): a=b",
    ] {
        let mut any = 0;
        r.line(l.as_bytes(), false, |_| any += 1);
        assert_eq!(any, 0, "{l}");
        assert!(!r.is_open(), "{l}");
    }
    // With the name of a host before it, as a central log has.
    let sent = format!("node=db-1 {}", SHELL.lines().next().unwrap());
    r.line(sent.as_bytes(), true, |_| {});
    let mut lost = 0;
    r.flush(|e| lost = e.lost());
    assert_eq!(lost, 1);
    // Any part of a real one, with any byte of it changed.
    let text = format!("{SHELL}\n{CHMOD}").replace('^', "\u{1d}");
    for l in text.lines() {
        for n in 0..l.len() {
            r.line(&l.as_bytes()[..n], true, |_| {});
            for b in [0u8, b'"', b'\'', b'=', b' ', b'[', 0xff] {
                let mut l = l.as_bytes().to_vec();
                l[n] = b;
                r.line(&l, false, |_| {});
            }
        }
    }
}
