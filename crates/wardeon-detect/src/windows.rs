// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Sigma rules about Windows: which events their log sources are, and which
//! field each of their names is.
//!
//! Windows calls its logs and the values in them by names of its own, and so
//! do the rules. The agent names the fields by [`wardeon_core::windows`], and
//! so does this, which is why a rule written for Windows runs as it is.

use std::fmt::{self, Write as _};

use wardeon_core::windows::{CODE, DATA, PROVIDER, RECORD_ID};
use wardeon_core::{ecs, source, windows};

use crate::sigma::{Check, Expr, Field, either, is, starts};
use crate::yaml::{Kind, Node};

const FILE_TYPE: &str = "file.type";
const SECURITY: &str = "Security";
const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";
const POWERSHELL: &str = "Microsoft-Windows-PowerShell/Operational";
/// PowerShell 7 and later.
const POWERSHELL_CORE: &str = "PowerShellCore/Operational";
const POWERSHELL_CLASSIC: &str = "Windows PowerShell";

/// The logs a rule means by `service`. Those the agent does not read unless
/// it is told to are here as well.
fn logs(service: &str) -> Option<&'static [&'static str]> {
    Some(match service {
        "security" => &[SECURITY],
        "system" => &["System"],
        "application" => &["Application"],
        "sysmon" => &[SYSMON],
        "powershell" => &[POWERSHELL, POWERSHELL_CORE],
        "powershell-classic" => &[POWERSHELL_CLASSIC],
        "windefend" => &["Microsoft-Windows-Windows Defender/Operational"],
        "firewall-as" => &["Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"],
        "taskscheduler" => &["Microsoft-Windows-TaskScheduler/Operational"],
        "terminalservices-localsessionmanager" => {
            &["Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"]
        }
        "wmi" => &["Microsoft-Windows-WMI-Activity/Operational"],
        "applocker" => &[
            "Microsoft-Windows-AppLocker/EXE and DLL",
            "Microsoft-Windows-AppLocker/MSI and Script",
            "Microsoft-Windows-AppLocker/Packaged app-Deployment",
            "Microsoft-Windows-AppLocker/Packaged app-Execution",
        ],
        // The agent calls what the server writes by the program's own name,
        // as on Linux.
        "openssh" => &["OpenSSH/Operational", "sshd", "sshd-session"],
        "bits-client" => &["Microsoft-Windows-Bits-Client/Operational"],
        "ntlm" => &["Microsoft-Windows-NTLM/Operational"],
        "dns-client" => &["Microsoft-Windows-DNS Client Events/Operational"],
        "dns-server" => &["DNS Server"],
        "dns-server-analytic" => &["Microsoft-Windows-DNS-Server/Analytical"],
        "driver-framework" => &["Microsoft-Windows-DriverFrameworks-UserMode/Operational"],
        "security-mitigations" => &[
            "Microsoft-Windows-Security-Mitigations/Kernel Mode",
            "Microsoft-Windows-Security-Mitigations/User Mode",
        ],
        "codeintegrity-operational" => &["Microsoft-Windows-CodeIntegrity/Operational"],
        "ldap" => &["Microsoft-Windows-LDAP-Client/Debug"],
        "lsa-server" => &["Microsoft-Windows-LSA/Operational"],
        "msexchange-management" => &["MSExchange Management"],
        "printservice-admin" => &["Microsoft-Windows-PrintService/Admin"],
        "printservice-operational" => &["Microsoft-Windows-PrintService/Operational"],
        "smbclient-security" => &["Microsoft-Windows-SmbClient/Security"],
        "smbclient-connectivity" => &["Microsoft-Windows-SmbClient/Connectivity"],
        "smbserver-connectivity" => &["Microsoft-Windows-SMBServer/Connectivity"],
        "shell-core" => &["Microsoft-Windows-Shell-Core/Operational"],
        "vhdmp" => &["Microsoft-Windows-VHDMP/Operational"],
        "appxdeployment-server" => &["Microsoft-Windows-AppXDeploymentServer/Operational"],
        "appxpackaging-om" => &["Microsoft-Windows-AppxPackaging/Operational"],
        "appmodel-runtime" => &["Microsoft-Windows-AppModel-Runtime/Admin"],
        "capi2" => &["Microsoft-Windows-CAPI2/Operational"],
        "certificateservicesclient-lifecycle-system" => {
            &["Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational"]
        }
        "diagnosis-scripted" => &["Microsoft-Windows-Diagnosis-Scripted/Operational"],
        "iis-configuration" => &["Microsoft-IIS-Configuration/Operational"],
        _ => return None,
    })
}

/// The events of a category: each pair is logs, and the numbers in them.
type Events = &'static [(&'static [&'static str], &'static [&'static str])];

fn events(category: &str) -> Option<Events> {
    Some(match category {
        // With Sysmon or without it.
        "process_creation" => &[(&[SYSMON], &["1"]), (&[SECURITY], &["4688"])],
        "file_change" => &[(&[SYSMON], &["2"])],
        "network_connection" => &[(&[SYSMON], &["3"])],
        "sysmon_status" => &[(&[SYSMON], &["4", "16"])],
        "process_termination" => &[(&[SYSMON], &["5"]), (&[SECURITY], &["4689"])],
        "driver_load" => &[(&[SYSMON], &["6"])],
        "image_load" => &[(&[SYSMON], &["7"])],
        "create_remote_thread" => &[(&[SYSMON], &["8"])],
        "raw_access_thread" => &[(&[SYSMON], &["9"])],
        "process_access" => &[(&[SYSMON], &["10"])],
        "file_event" => &[(&[SYSMON], &["11"])],
        "registry_add" | "registry_delete" => &[(&[SYSMON], &["12"])],
        "registry_set" => &[(&[SYSMON], &["13"])],
        "registry_rename" => &[(&[SYSMON], &["14"])],
        "registry_event" => &[(&[SYSMON], &["12", "13", "14"])],
        "create_stream_hash" => &[(&[SYSMON], &["15"])],
        "pipe_created" => &[(&[SYSMON], &["17", "18"])],
        "wmi_event" => &[(&[SYSMON], &["19", "20", "21"])],
        "dns_query" => &[(&[SYSMON], &["22"])],
        "file_delete" => &[(&[SYSMON], &["23", "26"])],
        "clipboard_capture" => &[(&[SYSMON], &["24"])],
        "process_tampering" => &[(&[SYSMON], &["25"])],
        "file_block_executable" => &[(&[SYSMON], &["27"])],
        "file_block_shredding" => &[(&[SYSMON], &["28"])],
        "file_executable_detected" => &[(&[SYSMON], &["29"])],
        "sysmon_error" => &[(&[SYSMON], &["255"])],
        "ps_module" => &[(&[POWERSHELL, POWERSHELL_CORE], &["4103"])],
        "ps_script" => &[(&[POWERSHELL, POWERSHELL_CORE], &["4104"])],
        "ps_classic_start" => &[(&[POWERSHELL_CLASSIC], &["400"])],
        "ps_classic_provider_start" => &[(&[POWERSHELL_CLASSIC], &["600"])],
        "ps_classic_script" => &[(&[POWERSHELL_CLASSIC], &["800"])],
        _ => return None,
    })
}

/// What the agent itself tells of files and the registry, for a category that
/// is about them: Sysmon is not on every host, and that is.
fn ours(category: &str) -> Option<Expr> {
    let (what, actions): (_, &[&str]) = match category {
        "file_event" => (is(FILE_TYPE, &["file"]), &["created", "modified"]),
        "file_delete" => (is(FILE_TYPE, &["file"]), &["deleted"]),
        "registry_add" => (there(ecs::REGISTRY_PATH), &["created"]),
        "registry_set" => (there(ecs::REGISTRY_PATH), &["created", "modified"]),
        "registry_delete" => (there(ecs::REGISTRY_PATH), &["deleted"]),
        "registry_event" => (
            there(ecs::REGISTRY_PATH),
            &["created", "modified", "deleted"],
        ),
        _ => return None,
    };
    let mut all = vec![
        from(&[source::INTEGRITY]),
        is(ecs::EVENT_ACTION, actions),
        what,
    ];
    if category.starts_with("file") {
        // A path with a drive, or of a share.
        all.push(starts(ecs::FILE_PATH, &["?:\\", "\\\\\\\\"]));
    }
    Some(Expr::And(all))
}

fn from(logs: &[&str]) -> Expr {
    either(Field::Source, logs)
}

fn there(name: &str) -> Expr {
    Expr::Test(Field::Named(name.to_owned()), Check::Exists)
}

/// Whether an event is from a log of Windows.
pub fn is_windows() -> Expr {
    there(RECORD_ID)
}

/// Which events a rule is about, as tests on them.
///
/// # Errors
/// The name of what no agent collects.
pub fn sources(service: &str, category: &str) -> Result<Expr, String> {
    let mut all = vec![is_windows()];
    if !service.is_empty() {
        let Some(logs) = logs(service) else {
            return Err(format!(
                "no agent collects the log `{service}` of Windows yet, so this rule cannot run"
            ));
        };
        all.push(from(logs));
    }
    if category.is_empty() {
        return Ok(Expr::And(all));
    }
    let Some(events) = events(category) else {
        return Err(format!(
            "no agent collects `{category}` records of Windows yet, so this rule cannot run"
        ));
    };
    let any = events
        .iter()
        .map(|(logs, codes)| Expr::And(vec![from(logs), is(CODE, codes)]));
    all.push(Expr::Or(any.collect()));
    let windows = Expr::And(all);
    Ok(match ours(category) {
        Some(ours) if service.is_empty() => Expr::Or(vec![windows, ours]),
        _ => windows,
    })
}

/// What a name in a rule is in an event.
#[derive(Debug, PartialEq, Eq)]
pub enum Named {
    /// This field.
    One(Field),
    /// One of these: which one depends on the event, and it never has both.
    Either(Field, Field),
    /// An account as `DOMAIN\name`, which the agent takes apart.
    Account,
}

/// What `name` is, in a rule about Windows.
pub fn named(name: &str) -> Named {
    let own = || Field::Named(format!("{DATA}{name}"));
    let of = |ecs: &str| Field::Named(ecs.to_owned());
    // An event about a group has the group where others have the account.
    if let Some((account, group)) = windows::field(name).zip(windows::of_group(name)) {
        return Named::Either(of(account), of(group));
    }
    Named::One(match name {
        "User" => return Named::Account,
        // Also the one that was cleared.
        "Channel" => return Named::Either(Field::Source, own()),
        // What is the text of an event is its message.
        "Message" | "ScriptBlockText" | "Data" => Field::Message,
        "EventID" => of(CODE),
        "Provider_Name" => of(PROVIDER),
        "Computer" | "ComputerName" => of(ecs::HOST_NAME),
        "EventRecordID" => of(RECORD_ID),
        _ if name.contains('.') => of(name),
        _ => windows::field(name).map_or_else(own, of),
    })
}

/// An event for a rule's own test, as Windows writes it. Of `values`, those
/// that every event has are called as in a rule, such as `EventID`; the others
/// are the event's own, and so are those below `UserData`, whatever they are
/// called.
pub fn written(values: &[(String, Node)]) -> String {
    let mut own = String::new();
    let [mut log, mut id, mut provider, mut host] = [""; 4];
    // The audit of something that was done, unless the test says otherwise.
    let mut keywords = "0x8020000000000000";
    for (name, value) in values {
        let text = value.text().unwrap_or_default();
        match name.as_str() {
            "Channel" if log.is_empty() => log = text,
            "EventID" => id = text,
            "Provider_Name" => provider = text,
            "Computer" => host = text,
            "Keywords" => keywords = text,
            // Values without a name.
            "Data" => {
                let several = match &value.kind {
                    Kind::Seq(all) => all.as_slice(),
                    _ => std::slice::from_ref(value),
                };
                for v in several {
                    let text = Escaped(v.text().unwrap_or_default());
                    let _ = write!(own, "<Data>{text}</Data>");
                }
            }
            "UserData" => {
                if let Kind::Map(all) = &value.kind {
                    for (name, value) in all {
                        push(&mut own, name, value.text().unwrap_or_default());
                    }
                }
            }
            name => push(&mut own, name, text),
        }
    }
    if host.is_empty() {
        host = "test-host";
    }
    let [log, id, provider, host, keywords] = [log, id, provider, host, keywords].map(Escaped);
    format!(
        "<Event><System><Provider Name='{provider}'/><EventID>{id}</EventID>\
         <Keywords>{keywords}</Keywords><EventRecordID>1</EventRecordID>\
         <Channel>{log}</Channel><Computer>{host}</Computer></System>\
         <EventData>{own}</EventData></Event>"
    )
}

fn push(own: &mut String, name: &str, value: &str) {
    let (name, value) = (Escaped(name), Escaped(value));
    let _ = write!(own, "<Data Name='{name}'>{value}</Data>");
}

/// Text as it is in XML.
struct Escaped<'a>(&'a str);

impl fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.chars().try_for_each(|c| match c {
            '&' => f.write_str("&amp;"),
            '<' => f.write_str("&lt;"),
            '>' => f.write_str("&gt;"),
            '\'' => f.write_str("&apos;"),
            '"' => f.write_str("&quot;"),
            c => f.write_char(c),
        })
    }
}

/// Whether Windows writes `value` where there is nothing. The agent leaves
/// such a field out.
pub fn is_nothing(value: &str) -> bool {
    matches!(value, "" | "-")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    use super::*;
    use crate::engine::{Engine, Scratch};
    use crate::sigma::{Body, parse};
    use wardeon_core::{Event, Limits};

    fn event(log: &str, code: &str, message: &str, fields: &[(&str, &str)]) -> Event {
        let mut e = Event::new(0, log, Limits::DEFAULT);
        e.set_message(message);
        e.push_field(CODE, code);
        e.push_field(RECORD_ID, "7");
        for (name, value) in fields {
            e.push_field(name, value);
        }
        e
    }

    /// Of `events`, the places of those that a rule with this log source and
    /// selection matches.
    pub(crate) fn hits(log_source: &str, selection: &str, events: &[Event]) -> Vec<usize> {
        let text = format!(
            "title: T\nid: I\nlogsource:\n  {log_source}\ndetection:\n  s:\n    {selection}\n  condition: s\n"
        );
        let rule = parse(&text).remove(0).unwrap();
        let Body::Event(e) = &rule.body else {
            return vec![usize::MAX];
        };
        let engine = Engine::new([e]).unwrap();
        assert_eq!(engine.always_count(), 0, "{selection} runs on every event");
        let mut s = Scratch::default();
        let all = events.iter().enumerate();
        all.filter(|(_, e)| !engine.run(e, &mut s).is_empty())
            .map(|(i, _)| i)
            .collect()
    }

    #[test]
    fn a_log_source_is_the_events_it_says() {
        let named = |log, code| event(log, code, "", &[("x.y", "1")]);
        let mut linux = Event::new(0, "security", Limits::DEFAULT);
        linux.push_field("x.y", "1");
        linux.push_field("process.command_line", "ls");
        let mut all = vec![
            named(SECURITY, "4688"),
            named(SECURITY, "1"),
            named(SYSMON, "1"),
            named(SYSMON, "4688"),
            named(POWERSHELL, "4104"),
            named(POWERSHELL_CORE, "4104"),
            named(POWERSHELL_CLASSIC, "400"),
            linux,
        ];
        let x = "x.y: 1";
        for (log_source, want) in [
            ("product: windows", vec![0, 1, 2, 3, 4, 5, 6]),
            ("product: windows\n  service: security", vec![0, 1]),
            ("product: windows\n  service: sysmon", vec![2, 3]),
            ("product: Windows\n  service: PowerShell", vec![4, 5]),
            ("product: windows\n  category: process_creation", vec![0, 2]),
            ("product: windows\n  category: ps_script", vec![4, 5]),
            ("product: windows\n  category: ps_classic_start", vec![6]),
            (
                "product: windows\n  service: security\n  category: process_creation",
                vec![0],
            ),
            ("product: linux\n  category: process_creation", vec![7]),
        ] {
            assert_eq!(hits(log_source, x, &all), want, "{log_source}");
        }
        // A command line on Windows is not one on Linux.
        for e in &mut all {
            e.push_field("process.command_line", "ls");
        }
        let linux = "product: linux\n  category: process_creation";
        assert_eq!(hits(linux, x, &all), [7]);
        let either = "category: process_creation";
        assert_eq!(hits(either, x, &all), [0, 1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn what_the_agent_tells_of_files_and_the_registry_counts_too() {
        let ours = |fields: &[(&str, &str)]| {
            let mut e = Event::new(0, source::INTEGRITY, Limits::DEFAULT);
            for (name, value) in fields {
                e.push_field(name, value);
            }
            e
        };
        let file = |action, path, kind| {
            ours(&[
                ("event.action", action),
                ("file.path", path),
                ("file.type", kind),
            ])
        };
        let value = |action| {
            ours(&[
                ("event.action", action),
                ("registry.path", r"HKLM\SOFTWARE\x"),
            ])
        };
        let all = [
            file("created", r"C:\inetpub\x.aspx", "file"),
            file("modified", r"\\files\web\x.aspx", "file"),
            file("deleted", r"C:\inetpub\x.aspx", "file"),
            file("attributes-modified", r"C:\inetpub\x.aspx", "file"),
            file("created", r"C:\inetpub\x.aspx", "dir"),
            file("created", "/srv/x.aspx", "file"),
            file("deleted", "/srv/x.aspx", "file"),
            event(SYSMON, "11", "", &[("file.path", r"C:\x.aspx")]),
            event(SYSMON, "1", "", &[("file.path", r"C:\x.aspx")]),
            value("created"),
            value("modified"),
            value("deleted"),
            event(SYSMON, "13", "", &[("registry.path", r"HKLM\x")]),
            event(SYSMON, "12", "", &[("registry.path", r"HKLM\x")]),
        ];
        let path = "TargetFilename|endswith: .aspx";
        let key = r"TargetObject|startswith: HKLM\";
        for (log_source, selection, want) in [
            (
                "product: windows\n  category: file_event",
                path,
                vec![0, 1, 7],
            ),
            ("product: linux\n  category: file_event", path, vec![5]),
            ("product: windows\n  category: file_delete", path, vec![2]),
            (
                "product: windows\n  category: registry_set",
                key,
                vec![9, 10, 12],
            ),
            (
                "product: windows\n  category: registry_add",
                key,
                vec![9, 13],
            ),
            (
                "product: windows\n  category: registry_delete",
                key,
                vec![11, 13],
            ),
            (
                "product: windows\n  category: registry_event",
                key,
                vec![9, 10, 11, 12, 13],
            ),
            // Only what Sysmon says, if that is what it asks for.
            (
                "product: windows\n  category: registry_set\n  service: sysmon",
                key,
                vec![12],
            ),
        ] {
            assert_eq!(hits(log_source, selection, &all), want, "{log_source}");
        }
    }

    #[test]
    fn a_name_is_the_field_that_the_agent_gives_it() {
        let all = [
            event(
                SECURITY,
                "4732",
                "said",
                &[
                    ("group.name", "Administrators"),
                    ("user.name", "eve"),
                    ("winlog.event_data.SubjectUserName", "eve"),
                    ("winlog.event_data.MemberSid", "S-1-5-21-1"),
                ],
            ),
            event(
                SECURITY,
                "4624",
                "said",
                &[
                    ("user.name", "SYSTEM"),
                    ("user.domain", "NT AUTHORITY"),
                    ("source.ip", "203.0.113.7"),
                    ("event.provider", "Microsoft-Windows-Security-Auditing"),
                    ("host.name", "dc01.corp.local"),
                ],
            ),
            event(
                "System",
                "104",
                "cleared",
                &[("winlog.event_data.Channel", "Security")],
            ),
        ];
        let none: [usize; 0] = [];
        for (selection, want) in [
            ("TargetUserName: administrators", &[0][..]),
            ("TargetUserName: system", &[1]),
            (
                "TargetUserName|neq: administrators\n    EventID: [4732, 4624]",
                &[1],
            ),
            ("TargetUserName|contains|all: [admin, trator]", &[0]),
            ("SubjectUserName: eve", &[0]),
            ("MemberSid|startswith: S-1-5-21-", &[0]),
            ("EventID: 4624", &[1]),
            ("Channel: Security", &[0, 1, 2]),
            ("Channel: System", &[2]),
            ("Provider_Name: Microsoft-Windows-Security-Auditing", &[1]),
            ("Computer|startswith: dc01", &[1]),
            ("IpAddress|cidr: 203.0.113.0/24", &[1]),
            ("Message: cleared", &[2]),
            ("winlog.event_data.MemberSid|exists: true", &[0]),
            // An account as Windows writes it, and as it is kept.
            (r"User: NT AUTHORITY\SYSTEM", &[1]),
            (r"User: NT AUTHORITY\\SYSTEM", &[1]),
            (r"User|startswith: NT AUTHORITY\", &[1]),
            (r"User|endswith: \SYSTEM", &[1]),
            (r"User|contains: AUTHORI", &[1]),
            (r"User|contains: RITY\SYS", &[1]),
            (r"User|re: '^NT A'", &[1]),
            ("User: system", &[1]),
            (r"User: CORP\SYSTEM", &none),
            (r"User: NT AUTHORITY", &none),
            (r"User|endswith: AUTHORITY", &none),
            (r"User|startswith: CORP\", &none),
            // What Windows writes for nothing is nothing.
            ("EventID: [4732, 4624]\n    IpAddress: '-'", &[0]),
            ("EventID: [4732, 4624]\n    IpAddress: ''", &[0]),
            ("EventID: [4732, 4624]\n    IpAddress: null", &[0]),
            ("EventID: [104, 4624]\n    TargetUserName: '-'", &[2]),
            ("EventID: [104, 4732]\n    TargetSid: '-'", &[0, 2]),
            (
                "EventID: [104, 4732]\n    TargetUserName|exists: false",
                &[2],
            ),
            ("MemberSid|contains: '-'", &[0]),
        ] {
            assert_eq!(
                hits("product: windows", selection, &all),
                want,
                "{selection}"
            );
        }
        assert_eq!(hits("product: Windows", "SubjectUserName: eve", &all), [0]);
        // On Linux a dash is a dash.
        let mut e = Event::new(0, "app", Limits::DEFAULT);
        e.push_field("source.ip", "-");
        assert_eq!(hits("product: linux", "source.ip: '-'", &[e]), [0]);
    }
}
