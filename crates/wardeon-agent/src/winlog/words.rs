// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What an event of Windows says, in a sentence.
//!
//! Windows has a page of text for each event, in the language of the host, and
//! takes long to put it together. An analyst reads one line, so that is what
//! there is here, for the events that matter most.
//!
//! In a sentence, `{name}` is the value of a field, `{.name}` of one that
//! keeps the name Windows gave it, and `{a|b}` of the first that is there.
//! What is in `[...]` is left out if a field in it is missing.

use std::fmt::Write as _;

use wardeon_core::Event;
use wardeon_core::windows::{CODE, DATA, PROVIDER};

/// The longest list of values, for an event with no sentence of its own.
const MAX_LIST: usize = 1024;

/// The sentence for the event `code` of the log `source`.
fn sentence(source: &str, code: u32) -> Option<&'static str> {
    Some(match source {
        "Security" => match code {
            1100 => "The event log service has stopped",
            1102 => "The Security log was cleared[ by {.SubjectUserName}]",
            1104 => "The Security log is full",
            4616 => "The time was changed[ by {.SubjectUserName}]",
            4624 => "{user.name} signed in[ from {source.ip}][ {.LogonType}]",
            4625 => {
                "{user.name} could not sign in[ from {source.ip}][ {.LogonType}][: {.SubStatus|.Status}]"
            }
            4634 | 4647 => "{user.name} signed out",
            4648 => {
                "{.SubjectUserName} signed in as {user.name} by giving the password[ of {.TargetServerName}]"
            }
            4657 => "{.SubjectUserName} changed {.ObjectName} {.ObjectValueName} in the registry",
            4662 => "{.SubjectUserName} used the directory object {.ObjectName}",
            4663 => "{.SubjectUserName} opened {.ObjectName}",
            4672 => "{user.name} signed in with the rights of an administrator",
            4688 => {
                "{user.name} started {process.command_line|process.executable}[ from {process.parent.executable}]"
            }
            4689 => "{process.executable} ended",
            4697 => {
                "The service {service.name} was installed[ by {.SubjectUserName}][: {.ServiceFileName}]"
            }
            4698 => "The task {.TaskName} was created[ by {.SubjectUserName}]",
            4699 => "The task {.TaskName} was deleted[ by {.SubjectUserName}]",
            4700 => "The task {.TaskName} was turned on[ by {.SubjectUserName}]",
            4701 => "The task {.TaskName} was turned off[ by {.SubjectUserName}]",
            4702 => "The task {.TaskName} was changed[ by {.SubjectUserName}]",
            4719 => "What Windows writes down was changed[ by {.SubjectUserName}]",
            4720 => "The account {user.name} was created[ by {.SubjectUserName}]",
            4722 => "The account {user.name} was turned on[ by {.SubjectUserName}]",
            4723 => "{user.name} changed the password",
            4724 => "The password of {user.name} was set[ by {.SubjectUserName}]",
            4725 => "The account {user.name} was turned off[ by {.SubjectUserName}]",
            4726 => "The account {user.name} was deleted[ by {.SubjectUserName}]",
            4727 | 4731 | 4754 => "The group {group.name} was created[ by {.SubjectUserName}]",
            4728 | 4732 | 4756 => {
                "{.MemberName|.MemberSid} was added to the group {group.name}[ by {.SubjectUserName}]"
            }
            4729 | 4733 | 4757 => {
                "{.MemberName|.MemberSid} was taken out of the group {group.name}[ by {.SubjectUserName}]"
            }
            4730 | 4734 | 4758 => "The group {group.name} was deleted[ by {.SubjectUserName}]",
            4735 | 4737 | 4755 => "The group {group.name} was changed[ by {.SubjectUserName}]",
            4738 => "The account {user.name} was changed[ by {.SubjectUserName}]",
            4739 => "The rules for passwords and accounts were changed[ by {.SubjectUserName}]",
            4740 => {
                "The account {user.name} is locked after too many wrong passwords[ from {user.domain}]"
            }
            4767 => "The account {user.name} was unlocked[ by {.SubjectUserName}]",
            4768 => "{user.name} asked for a Kerberos ticket[ from {source.ip}][: {.Status}]",
            4769 => {
                "{user.name} asked for a Kerberos ticket to {service.name}[ from {source.ip}][: {.Status}]"
            }
            4771 => "{user.name} could not sign in with Kerberos[ from {source.ip}][: {.Status}]",
            4776 => "The password of {user.name} was checked[ for {.Workstation}][: {.Status}]",
            4778 => "{.AccountName} came back to a session[ from {.ClientAddress|source.ip}]",
            4779 => "{.AccountName} left a session[ from {.ClientAddress|source.ip}]",
            4781 => "The account {.OldTargetUserName} is now called {.NewTargetUserName}",
            4946 => "A rule was added to the firewall[: {.RuleName}]",
            4947 => "A rule of the firewall was changed[: {.RuleName}]",
            4948 => "A rule of the firewall was deleted[: {.RuleName}]",
            4950 => "A setting of the firewall was changed[: {.SettingType}]",
            5025 => "The firewall has stopped",
            5136 => "{.SubjectUserName} changed {.AttributeLDAPDisplayName} of {.ObjectDN}",
            5140 => "{user.name} opened the share {.ShareName}[ from {source.ip}]",
            5145 => {
                "{user.name} looked at {.RelativeTargetName} in {.ShareName}[ from {source.ip}]"
            }
            _ => return None,
        },
        "System" => match code {
            104 => "The log {.Channel} was cleared[ by {.SubjectUserName}]",
            6005 => "The event log service has started",
            6006 => "The event log service has stopped",
            7031 | 7034 => "The service {.param1} ended unexpectedly",
            7036 => "The service {.param1} is now {.param2}",
            7040 => "The start of the service {.param1} was changed from {.param2} to {.param3}",
            7045 => {
                "The service {service.name} was installed[ to run as {.AccountName}][: {.ImagePath}]"
            }
            _ => return None,
        },
        "Microsoft-Windows-Windows Defender/Operational" => match code {
            1006 | 1116 => "Defender found {.ThreatName}[ in {.Path}]",
            1007 | 1117 => "Defender dealt with {.ThreatName}[ in {.Path}][: {.ActionName}]",
            1008 | 1118 | 1119 => "Defender could not deal with {.ThreatName}[ in {.Path}]",
            1013 => "The history of Defender was deleted[ by {user.name}]",
            5001 => "Defender no longer looks at files as they are opened",
            5004 => "The settings of Defender's watch over files were changed",
            5007 => "A setting of Defender was changed[ to {.NewValue}]",
            5010 => "Defender no longer looks for spyware",
            5012 => "Defender no longer looks for viruses",
            5013 => "Defender kept a setting from being changed[: {.Value}]",
            _ => return None,
        },
        "Microsoft-Windows-Sysmon/Operational" => match code {
            1 => {
                "[{user.name} started ]{process.command_line|process.executable}[ from {process.parent.executable}]"
            }
            2 => "{process.executable} changed when {file.path} was created",
            3 => {
                "{process.executable} connected to {destination.domain|destination.ip}[ port {destination.port}]"
            }
            5 => "{process.executable} ended",
            6 => "The driver {.ImageLoaded} was loaded",
            7 => "{process.executable} loaded {.ImageLoaded}",
            8 => "{.SourceImage} started a thread in {.TargetImage}",
            10 => "{.SourceImage} opened the process {.TargetImage}",
            11 => "{process.executable} created {file.path}",
            12 => "{process.executable} created or deleted {registry.path}",
            13 => "{process.executable} set {registry.path}[ to {registry.data.strings}]",
            14 => "{process.executable} gave {registry.path} another name",
            15 => "{process.executable} created the stream {file.path}",
            16 => "The settings of Sysmon were changed",
            17 | 18 => "{process.executable} opened the pipe {.PipeName}",
            19..=21 => "Something was set up to run by WMI[: {.Name|.Consumer}]",
            22 => "{process.executable} asked the DNS for {dns.question.name}",
            23 | 26 => "{process.executable} deleted {file.path}",
            25 => "{process.executable} was replaced in memory",
            _ => return None,
        },
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" => match code {
            21 => "{user.name} signed in to a session[ from {source.ip}]",
            22 => "{user.name} has a desktop[ from {source.ip}]",
            23 => "{user.name} signed out of a session",
            24 => "{user.name} left a session[ from {source.ip}]",
            25 => "{user.name} came back to a session[ from {source.ip}]",
            _ => return None,
        },
        "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational" => match code {
            1149 => "Remote desktop was opened[ for {user.name}][ from {source.ip}]",
            _ => return None,
        },
        "Microsoft-Windows-TaskScheduler/Operational" => match code {
            106 => "The task {.TaskName} was created[ by {.UserContext}]",
            140 => "The task {.TaskName} was changed[ by {.UserName}]",
            141 => "The task {.TaskName} was deleted[ by {.UserName}]",
            200 => "The task {.TaskName} started {.ActionName}",
            _ => return None,
        },
        "Microsoft-Windows-WMI-Activity/Operational" => match code {
            5861 => "Something was set up to run by WMI[: {.CONSUMER}]",
            _ => return None,
        },
        _ => return None,
    })
}

/// What Windows writes as a number, in words. Nothing for one that says that
/// nothing was wrong.
fn word<'a>(name: &str, value: &'a str) -> &'a str {
    match (name, value) {
        (".LogonType", "2") => "at the console",
        (".LogonType", "3") => "over the network",
        (".LogonType", "4") => "to run a task",
        (".LogonType", "5") => "to run a service",
        (".LogonType", "7") => "to unlock the screen",
        (".LogonType", "8") => "over the network, with the password in the clear",
        (".LogonType", "9") => "to use other rights over the network",
        (".LogonType", "10") => "by remote desktop",
        (".LogonType", "11" | "12" | "13") => "with a password this host remembers",
        (".SubStatus" | ".Status", _) => match value.get(2..).unwrap_or_default() {
            "0" => "",
            "c0000064" | "C0000064" | "6" => "there is no such account",
            "c000006a" | "C000006A" | "18" => "wrong password",
            "c000006d" | "C000006D" => "wrong name or password",
            "c000006e" | "C000006E" => "this account may not sign in here",
            "c000006f" | "C000006F" => "not at this time",
            "c0000070" | "C0000070" => "not from this computer",
            "c0000071" | "C0000071" | "17" => "the password is too old",
            "c0000072" | "C0000072" | "12" => "the account is turned off",
            "c000015b" | "C000015B" => "the account may not sign in this way",
            "c0000193" | "C0000193" => "the account has expired",
            "c0000224" | "C0000224" => "the password has to be changed first",
            "c0000234" | "C0000234" => "the account is locked",
            _ => value,
        },
        _ => value,
    }
}

/// The value of what Windows calls `name` and Wardeon calls nothing else.
pub fn own<'a>(event: &'a Event, name: &str) -> Option<&'a str> {
    let mut all = event.fields();
    all.find(|(n, _)| n.strip_prefix(DATA) == Some(name))
        .map(|(_, v)| v)
}

/// The value of the first of `names` that `event` has.
fn value<'a>(event: &'a Event, names: &str) -> Option<&'a str> {
    names.split('|').find_map(|name| {
        let found = match name.strip_prefix('.') {
            None => event.field(name),
            Some(name) => own(event, name),
        };
        found.map(|v| word(name, v)).filter(|v| !v.is_empty())
    })
}

/// Puts what `event` says in `out`. Its values are the fields from number
/// `data` on.
pub fn say(event: &Event, data: usize, out: &mut String) {
    out.clear();
    let code = event.field(CODE).unwrap_or_default();
    let known = code.parse().ok().and_then(|c| sentence(event.source(), c));
    if let Some(sentence) = known {
        fill(event, sentence, out);
        return;
    }
    let provider = event.field(PROVIDER).unwrap_or_default();
    let _ = write!(out, "{provider} event {code}");
    let mut before = ": ";
    for (name, value) in event.fields().skip(data) {
        if out.len() + value.len() > MAX_LIST {
            continue;
        }
        let name = name.strip_prefix(DATA).unwrap_or(name);
        let _ = write!(out, "{before}{name}={value}");
        before = ", ";
    }
}

fn fill(event: &Event, sentence: &str, out: &mut String) {
    let mut rest = sentence;
    while let Some((plain, more)) = rest.split_once('[') {
        // A field outside of brackets belongs to the sentence whether it is
        // there or not.
        part(event, plain, true, out);
        let Some((inside, more)) = more.split_once(']') else {
            return;
        };
        let before = out.len();
        if !part(event, inside, false, out) {
            out.truncate(before);
        }
        rest = more;
    }
    part(event, rest, true, out);
}

/// Puts `text` in `out` with its fields. Says whether all were there; if one
/// is not, that is all, unless there `must` be something.
fn part(event: &Event, mut text: &str, must: bool, out: &mut String) -> bool {
    while let Some((plain, more)) = text.split_once('{') {
        out.push_str(plain);
        let Some((names, more)) = more.split_once('}') else {
            return false;
        };
        match value(event, names) {
            Some(v) => out.push_str(v),
            None if must => out.push_str("(unknown)"),
            None => return false,
        }
        text = more;
    }
    out.push_str(text);
    true
}
