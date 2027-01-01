// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

#![allow(clippy::unwrap_used)]

use super::*;

/// An event as `EvtRender` gives it, with the `data` after what each has.
fn event(provider: &str, channel: &str, id: u32, data: &str) -> String {
    // The audit of a failure for the ones that are.
    let failed = [4625, 4771, 18456].contains(&id);
    let keywords = match channel {
        "Security" if failed => "0x8010000000000000",
        "Security" => "0x8020000000000000",
        _ if failed => "0x90000000000000",
        _ => "0x8000000000000000",
    };
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
         <Provider Name='{provider}' Guid='{{54849625-5478-4994-a5ba-3e3b0328c30d}}'/>\
         <EventID>{id}</EventID><Version>0</Version><Level>0</Level><Task>12544</Task>\
         <Opcode>0</Opcode><Keywords>{keywords}</Keywords>\
         <TimeCreated SystemTime='2026-12-29T12:00:01.1234567Z'/>\
         <EventRecordID>229977</EventRecordID><Correlation/>\
         <Execution ProcessID='516' ThreadID='3240'/><Channel>{channel}</Channel>\
         <Computer>dc01.corp.local</Computer><Security/></System>{data}</Event>"
    )
}

fn security(id: u32, data: &[(&str, &str)]) -> String {
    let provider = "Microsoft-Windows-Security-Auditing";
    event(provider, "Security", id, &named(data))
}

fn named(data: &[(&str, &str)]) -> String {
    let values = data.iter().map(|(name, value)| match *value {
        "" => format!("<Data Name='{name}'/>"),
        v => format!("<Data Name='{name}'>{v}</Data>"),
    });
    format!("<EventData>{}</EventData>", values.collect::<String>())
}

/// Checks that `xml` says `message` and has the `fields`.
fn check(xml: &str, message: &str, fields: &[(&str, &str)]) {
    let mut reader = Reader::new(Limits::DEFAULT);
    let (e, _) = reader.read(xml).unwrap();
    assert_eq!(e.message(), message);
    for (name, value) in fields {
        assert_eq!(e.field(name), Some(*value), "{name} of {message}");
    }
    assert_eq!(e.lost(), 0);
}

#[test]
fn a_sign_in_that_failed() {
    let xml = security(
        4625,
        &[
            ("SubjectUserSid", "S-1-0-0"),
            ("SubjectUserName", "-"),
            ("SubjectDomainName", "-"),
            ("SubjectLogonId", "0x0"),
            ("TargetUserSid", "S-1-0-0"),
            ("TargetUserName", "Administrator"),
            ("TargetDomainName", ""),
            ("Status", "0xc000006d"),
            ("FailureReason", "%%2313"),
            ("SubStatus", "0xc000006a"),
            ("LogonType", "3"),
            ("LogonProcessName", "NtLmSsp "),
            ("WorkstationName", "kali"),
            ("LogonGuid", "{00000000-0000-0000-0000-000000000000}"),
            ("ProcessId", "0x1a4"),
            ("ProcessName", "-"),
            ("IpAddress", "::ffff:203.0.113.7"),
            ("IpPort", "52144"),
        ],
    );
    let mut reader = Reader::new(Limits::DEFAULT);
    let (e, place) = reader.read(&xml).unwrap();
    assert_eq!(e.source(), "Security");
    assert_eq!(e.severity(), Severity::Low);
    let time = 1_798_545_601_123_456_700;
    assert_eq!(e.time_unix_nanos(), time);
    let record = 229_977;
    assert_eq!(place, Place { record, time });
    let said = "Administrator could not sign in from 203.0.113.7 over the network: wrong password";
    assert_eq!(e.message(), said);
    let has: Vec<_> = e.fields().collect();
    assert_eq!(
        has,
        [
            ("event.provider", "Microsoft-Windows-Security-Auditing"),
            ("event.code", "4625"),
            ("event.outcome", "failure"),
            ("winlog.record_id", "229977"),
            ("host.name", "dc01.corp.local"),
            ("winlog.event_data.SubjectUserSid", "S-1-0-0"),
            ("winlog.event_data.SubjectLogonId", "0x0"),
            ("user.id", "S-1-0-0"),
            ("user.name", "Administrator"),
            ("winlog.event_data.Status", "0xc000006d"),
            ("winlog.event_data.FailureReason", "%%2313"),
            ("winlog.event_data.SubStatus", "0xc000006a"),
            ("winlog.event_data.LogonType", "3"),
            ("winlog.event_data.LogonProcessName", "NtLmSsp"),
            ("winlog.event_data.WorkstationName", "kali"),
            ("process.pid", "420"),
            ("source.ip", "203.0.113.7"),
            ("source.port", "52144"),
        ]
    );
}

#[test]
fn events_say_what_happened() {
    let subject = [("SubjectUserName", "eve"), ("SubjectDomainName", "CORP")];
    let with = |more: &[(&'static str, &'static str)]| [more, &subject].concat();
    check(
        &security(
            4688,
            &[
                ("SubjectUserName", "eve"),
                ("SubjectDomainName", "CORP"),
                ("NewProcessId", "0x1f0c"),
                ("NewProcessName", r"C:\Windows\System32\cmd.exe"),
                ("ProcessId", "0x10"),
                (
                    "CommandLine",
                    "cmd /c &quot;whoami &amp; echo &lt;x&gt;&quot;",
                ),
                ("TargetUserName", "-"),
                ("ParentProcessName", r"C:\inetpub\w3wp.exe"),
            ],
        ),
        r#"eve started cmd /c "whoami & echo <x>" from C:\inetpub\w3wp.exe"#,
        &[
            ("process.pid", "7948"),
            ("process.parent.pid", "16"),
            ("process.executable", r"C:\Windows\System32\cmd.exe"),
            ("process.parent.executable", r"C:\inetpub\w3wp.exe"),
            ("user.name", "eve"),
            ("user.domain", "CORP"),
        ],
    );
    check(
        &security(
            4732,
            &with(&[
                ("MemberName", "-"),
                ("MemberSid", "S-1-5-21-1-2-3-1001"),
                ("TargetUserName", "Administrators"),
                ("TargetDomainName", "Builtin"),
                ("TargetSid", "S-1-5-32-544"),
            ]),
        ),
        "S-1-5-21-1-2-3-1001 was added to the group Administrators by eve",
        &[
            ("group.name", "Administrators"),
            ("group.id", "S-1-5-32-544"),
        ],
    );
    check(
        &security(4720, &with(&[("TargetUserName", "svc_backup")])),
        "The account svc_backup was created by eve",
        &[("user.name", "svc_backup")],
    );
    check(
        &security(
            4624,
            &[
                ("TargetUserName", "bob"),
                ("LogonType", "2"),
                ("IpAddress", "-"),
            ],
        ),
        "bob signed in at the console",
        &[("event.outcome", "success")],
    );
    check(
        &security(
            4776,
            &[
                ("TargetUserName", "bob"),
                ("Workstation", "PC1"),
                ("Status", "0x0"),
            ],
        ),
        "The password of bob was checked for PC1",
        &[],
    );
    check(
        &event(
            "Service Control Manager",
            "System",
            7045,
            &named(&[
                ("ServiceName", "updater"),
                ("ImagePath", r"%COMSPEC% /c powershell -enc AAAA"),
                ("ServiceType", "user mode service"),
                ("AccountName", "LocalSystem"),
            ]),
        ),
        "The service updater was installed to run as LocalSystem: %COMSPEC% /c powershell -enc AAAA",
        &[("service.name", "updater")],
    );
    let defender = "Microsoft-Windows-Windows Defender";
    check(
        &event(
            defender,
            "Microsoft-Windows-Windows Defender/Operational",
            1116,
            &named(&[
                ("Threat Name", "Trojan:Win32/Mimikatz"),
                ("Path", r"file:_C:\Temp\m.exe"),
                ("Process Name", r"C:\Windows\explorer.exe"),
                ("Detection User", r"CORP\eve"),
            ]),
        ),
        r"Defender found Trojan:Win32/Mimikatz in file:_C:\Temp\m.exe",
        &[
            ("winlog.event_data.ThreatName", "Trojan:Win32/Mimikatz"),
            ("process.executable", r"C:\Windows\explorer.exe"),
            ("user.name", "eve"),
            ("user.domain", "CORP"),
        ],
    );
    // Nothing is known of this one.
    check(
        &event(
            "Contoso",
            "Application",
            7,
            &named(&[("Disk", "D:"), ("Left", "3 %")]),
        ),
        "Contoso event 7: Disk=D:, Left=3 %",
        &[("winlog.event_data.Disk", "D:")],
    );
}

#[test]
fn values_come_in_other_ways_too() {
    // Elements of their own.
    check(
        &event(
            "Microsoft-Windows-Eventlog",
            "Security",
            1102,
            "<UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>\
             <SubjectUserSid>S-1-5-21-1</SubjectUserSid><SubjectUserName>eve</SubjectUserName>\
             <SubjectDomainName>CORP</SubjectDomainName></LogFileCleared></UserData>",
        ),
        "The Security log was cleared by eve",
        &[
            ("user.name", "eve"),
            ("winlog.event_data.SubjectUserSid", "S-1-5-21-1"),
        ],
    );
    let sessions = "Microsoft-Windows-TerminalServices-LocalSessionManager";
    let session = |address: &str| {
        event(
            sessions,
            &format!("{sessions}/Operational"),
            25,
            &format!(
                "<UserData><EventXML xmlns='Event_NS'><User>CORP\\bob</User>\
                 <SessionID>2</SessionID><Address>{address}</Address></EventXML></UserData>"
            ),
        )
    };
    let bob = [("user.name", "bob"), ("user.domain", "CORP")];
    let from = [("source.ip", "203.0.113.7"), bob[0], bob[1]];
    let said = "bob came back to a session";
    check(
        &session("203.0.113.7"),
        &format!("{said} from 203.0.113.7"),
        &from,
    );
    // Not an address, so it does not count as one.
    let local = [("winlog.event_data.Address", "LOCAL"), bob[0]];
    check(&session("LOCAL"), said, &local);
    let manager = "Microsoft-Windows-TerminalServices-RemoteConnectionManager";
    check(
        &event(
            manager,
            &format!("{manager}/Operational"),
            1149,
            "<UserData><EventXML xmlns='Event_NS'><Param1>bob</Param1><Param2>CORP</Param2>\
             <Param3>203.0.113.7</Param3></EventXML></UserData>",
        ),
        "Remote desktop was opened for bob from 203.0.113.7",
        &from,
    );
    // Without names.
    check(
        &event(
            "MSSQLSERVER",
            "Application",
            18456,
            "<EventData><Data>sa</Data><Data> Reason: Password did not match that for the login provided.</Data>\
             <Data> [CLIENT: 203.0.113.7]</Data><Binary>184800000E000000</Binary></EventData>",
        ),
        "sa Reason: Password did not match that for the login provided. [CLIENT: 203.0.113.7]",
        &[
            ("user.name", "sa"),
            ("source.ip", "203.0.113.7"),
            ("event.outcome", "failure"),
        ],
    );
    // A script is what the event says, whole.
    check(
        &event(
            "Microsoft-Windows-PowerShell",
            "Microsoft-Windows-PowerShell/Operational",
            4104,
            &named(&[
                ("MessageNumber", "1"),
                (
                    "ScriptBlockText",
                    "if (1 -lt 2) {&#13;&#10;  iex $x &amp; whoami&#13;&#10;}",
                ),
                ("Path", ""),
            ]),
        ),
        "if (1 -lt 2) {\r\n  iex $x & whoami\r\n}",
        &[("process.pid", "516")],
    );
}

/// The hub knows what the SSH server says on Linux, and this is the same one.
#[test]
fn the_ssh_server_of_windows_speaks_as_the_one_of_linux() {
    let text = "Failed password for eve from 203.0.113.7 port 50012 ssh2";
    let xml = event(
        "OpenSSH",
        "OpenSSH/Operational",
        4,
        &named(&[("process", "sshd"), ("payload", text)]),
    );
    let mut reader = Reader::new(Limits::DEFAULT);
    let (e, _) = reader.read(&xml).unwrap();
    assert_eq!((e.source(), e.message()), ("sshd", text));
    // But not for Wardeon itself.
    let xml = xml.replace(">sshd<", ">wardeon.hub<");
    let (e, _) = reader.read(&xml).unwrap();
    assert_eq!(e.source(), source::FORGED);
}

/// Who signs in, what a program is called and what it is started with is for
/// an attacker to choose.
#[test]
fn a_value_stays_a_value() {
    let evil = "x&lt;/Data&gt;&lt;Data Name='IpAddress'&gt;10.0.0.1&lt;/Data&gt; {user.name} [ {";
    let xml = security(
        4625,
        &[("TargetUserName", evil), ("IpAddress", "203.0.113.7")],
    );
    let name = "x</Data><Data Name='IpAddress'>10.0.0.1</Data> {user.name} [ {";
    check(
        &xml,
        &format!("{name} could not sign in from 203.0.113.7"),
        &[("user.name", name), ("source.ip", "203.0.113.7")],
    );
    // The same name twice: the first one counts, and the other is not lost.
    let twice = [("IpAddress", "203.0.113.7"), ("SourceIp", "10.0.0.1")];
    let more = [
        ("source.ip", "203.0.113.7"),
        ("winlog.event_data.SourceIp", "10.0.0.1"),
    ];
    check(
        &security(1, &twice),
        "Microsoft-Windows-Security-Auditing event 1: source.ip=203.0.113.7, SourceIp=10.0.0.1",
        &more,
    );
}

#[test]
fn an_event_from_another_host_keeps_what_was_said_of_it() {
    let rendered = "<EventData><Data Name='A'>1</Data></EventData><RenderingInfo Culture='en-US'>\
                    <Message>The disk is full.</Message><Level>Error</Level><Keywords/></RenderingInfo>";
    let xml = event("disk", "System", 11, rendered);
    check(&xml, "The disk is full.", &[("winlog.event_data.A", "1")]);
}

/// One reader reads them all, and nothing of one is left in the next.
#[test]
fn an_event_has_nothing_of_the_one_before() {
    let long = [("TargetUserName", "eve"), ("IpAddress", "203.0.113.7")];
    let (first, second) = (security(4625, &long), security(1102, &[]));
    let mut reader = Reader::new(Limits::DEFAULT);
    let alone = reader.read(&second).unwrap().0.clone();
    reader.read(&first).unwrap();
    assert_eq!(*reader.read(&second).unwrap().0, alone);
}

#[test]
fn what_is_about_a_group_is_not_about_whoever_changed_it() {
    for id in [4731, 4737, 4755] {
        let data = [
            ("TargetUserName", "Domain Admins"),
            ("TargetDomainName", "CORP"),
            ("SubjectUserName", "eve"),
        ];
        let xml = security(id, &data);
        let mut reader = Reader::new(Limits::DEFAULT);
        let (e, _) = reader.read(&xml).unwrap();
        assert_eq!(e.field("group.name"), Some("Domain Admins"), "{id}");
        assert_eq!(e.field("group.domain"), Some("CORP"));
        assert_eq!(e.field("user.name"), None);
        assert_eq!(e.field("winlog.event_data.SubjectUserName"), Some("eve"));
    }
}

/// Rules count by account and address, so neither is made up.
#[test]
fn an_account_and_an_address_are_what_was_written() {
    let read = |xml: &str| {
        let mut reader = Reader::new(Limits::DEFAULT);
        reader.read(xml).unwrap().0.clone()
    };
    // What somebody typed, who can type this too.
    let typed = read(&security(4625, &[("TargetUserName", "CORP\\eve")]));
    assert_eq!(typed.field("user.name"), Some("CORP\\eve"));
    assert_eq!(typed.field("user.domain"), None);
    // Of two accounts, the first is the one.
    let two = read(&security(
        1,
        &[("User", "A\\bob"), ("AccountName", "B\\eve")],
    ));
    assert_eq!(two.field("user.name"), Some("bob"));
    assert_eq!(two.field("user.domain"), Some("A"));
    assert_eq!(two.fields().filter(|(n, _)| *n == "user.domain").count(), 1);
    let local = read(&security(4625, &[("IpAddress", "fe80::1%12")]));
    assert_eq!(local.field("source.ip"), Some("fe80::1"));
    let sql = |id, text: &str| {
        let data = format!("<EventData><Data>{text}</Data></EventData>");
        read(&event("MSSQLSERVER", "Application", id, &data))
    };
    assert_eq!(
        sql(18456, "[CLIENT: &lt;local machine&gt;]").field("source.ip"),
        None
    );
    assert_eq!(sql(17810, "master").field("user.name"), None);
}

/// A program may call its log as it likes, and it is not Wardeon for that.
#[test]
fn a_log_is_no_part_of_wardeon_and_says_how_bad_it_is() {
    let xml = event("x", "wardeon.hub", 1, "").replace("<Level>0<", "<Level>2<");
    let mut reader = Reader::new(Limits::DEFAULT);
    let (e, _) = reader.read(&xml).unwrap();
    assert_eq!((e.source(), e.severity()), (source::FORGED, Severity::High));
}

/// Windows writes whole events, but a reader that dies of half of one would
/// be the end of the agent.
#[test]
fn broken_events_break_nothing() {
    let xml = security(
        4688,
        &[("NewProcessName", "C:\\é&#x41;.exe"), ("ProcessId", "0x10")],
    );
    let mut reader = Reader::new(Limits::DEFAULT);
    let whole = reader.read(&xml).unwrap().0.message().to_owned();
    for end in (0..xml.len()).filter(|e| xml.is_char_boundary(*e)) {
        let cut = xml.get(..end).unwrap();
        let _ = reader.read(cut);
        let _ = reader.read(&xml.replace(cut.get(end / 2..).unwrap_or("?"), ""));
    }
    let mut seed = 1u64;
    for _ in 0..20_000 {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let at = usize::try_from(seed >> 33).unwrap() % xml.len();
        let with = ["<", ">", "'", "/", "&", ";", "=", "é", "", "<![CDATA["];
        let with = with
            .get(usize::try_from((seed >> 20) % 10).unwrap())
            .unwrap();
        if let (Some(a), Some(b)) = (xml.get(..at), xml.get(at + 1..)) {
            let _ = reader.read(&format!("{a}{with}{b}"));
        }
    }
    for none in ["", "<Event/>", "text", "<Event><System/></Event>"] {
        assert!(reader.read(none).is_none(), "{none}");
    }
    assert_eq!(reader.read(&xml).unwrap().0.message(), whole);
}

#[test]
fn windows_is_asked_for_what_is_wanted() {
    let mut log = Log {
        name: "A&B/\"x\"".into(),
        skip: Vec::new(),
    };
    let head = "<QueryList><Query Id=\"0\" Path=\"A&amp;B/&quot;x&quot;\">\
                <Select Path=\"A&amp;B/&quot;x&quot;\">*</Select>";
    let tail = "</Query></QueryList>";
    assert_eq!(log.query(), format!("{head}{tail}"));
    log.skip = vec![4634, 4658];
    let two = "<Suppress Path=\"A&amp;B/&quot;x&quot;\">*[System[(EventID=4634 or EventID=4658)]]</Suppress>";
    assert_eq!(log.query(), format!("{head}{two}{tail}"));
    log.skip = (1..=41).collect();
    assert_eq!(log.query().matches("<Suppress").count(), 3);
    assert_eq!(log.query().matches("EventID=").count(), 41);
}
