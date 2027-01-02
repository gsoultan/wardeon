// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What Zeek writes of the connections it saw on a network, as JSON.
//!
//! Zeek has a log for each thing it knows, and an entry does not say which
//! one it is from: its file has that name, such as `dns.log`. What sends them
//! elsewhere adds it as `_path`. Members of the same name mean other things
//! in other logs, so which it is has to be known before they are read.

use wardeon_core::{Event, ecs};

/// The source of what Zeek writes.
pub const ZEEK: &str = "zeek";
/// The field for the log an entry is from: `zeek.dns`.
pub const LOG: &str = "event.dataset";

/// What has to come together until an entry is believed to be Zeek's: the time
/// as it writes it, and one thing nobody else has. Programs write what somebody
/// sent them too, and a request that calls itself Zeek's would be none for the
/// rules of web servers.
pub const BOTH: u8 = TIME | ITS;
const TIME: u8 = 1;
const ITS: u8 = 2;
/// The longest name of a log.
const MAX_LOG: usize = 32;
/// The longest message made of an entry that has none.
const MAX_MESSAGE: usize = 200;

/// What a member says for whether Zeek wrote the entry.
pub fn sign(written: &str, name: &str, value: &str) -> u8 {
    match name {
        "id.orig_h" | "fuid" | "uids" | "certificate.serial" => ITS,
        "note" if is_note(value) => ITS,
        "path" if written == "_path" && is_log(value) => ITS,
        "ts" => TIME,
        _ => 0,
    }
}

/// Whether `text` is what Zeek calls something it found: `Scan::Port_Scan`.
fn is_note(text: &str) -> bool {
    let word = |s: &str| {
        let ok = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        !s.is_empty() && s.bytes().all(ok)
    };
    text.split_once("::")
        .is_some_and(|(a, b)| word(a) && word(b))
}

/// Whether `name` may be that of a log.
pub fn is_log(name: &str) -> bool {
    let word = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
    (1..=MAX_LOG).contains(&name.len()) && name.bytes().all(word)
}

/// The log that is in the file at `path`, and what that place says for
/// whether Zeek wrote it: `/opt/zeek/logs/current/dns.log`.
pub fn log_in(path: &str) -> Option<(&str, u8)> {
    let (folder, file) = path.rsplit_once(['/', '\\'])?;
    let (name, rest) = file.split_once('.')?;
    let name = name.strip_prefix("json_streaming_").unwrap_or(name);
    let its = folder.split(['/', '\\']).any(|f| f == ZEEK || f == "bro");
    (is_log(name) && rest.ends_with("log")).then_some((name, if its { ITS } else { 0 }))
}

/// The name others have for what Zeek calls `name` in `log`, which is empty if
/// nothing says which one it is. Those that mean the same everywhere are known
/// already.
pub fn known(log: &str, name: &str) -> Option<&'static str> {
    Some(match (log, name) {
        ("dns" | "", "query") => ecs::DNS_QUESTION,
        ("conn", "service") => ecs::NETWORK_PROTOCOL,
        ("conn", "orig_bytes") => ecs::SOURCE_BYTES,
        ("conn", "resp_bytes") => ecs::DESTINATION_BYTES,
        ("files" | "", "sha256") => ecs::FILE_SHA256,
        ("files", "filename") | ("smb_files", "name") => ecs::FILE_NAME,
        ("notice" | "", "note") => ecs::RULE_NAME,
        ("http", "host") => ecs::URL_DOMAIN,
        ("http", "response_body_len") => ecs::HTTP_BYTES,
        ("ssl", "server_name") => ecs::DESTINATION_DOMAIN,
        _ => return None,
    })
}

/// Says in `into` what an entry of `log` is about: who spoke to whom, and of
/// what.
pub fn message(event: &Event, log: &str, into: &mut String) {
    const ABOUT: [&str; 19] = [
        ecs::RULE_NAME,
        ecs::NETWORK_TRANSPORT,
        ecs::NETWORK_PROTOCOL,
        "conn_state",
        ecs::HTTP_METHOD,
        ecs::URL_DOMAIN,
        ecs::URL_ORIGINAL,
        ecs::HTTP_STATUS,
        ecs::DNS_QUESTION,
        "qtype_name",
        "rcode_name",
        ecs::DESTINATION_DOMAIN,
        "endpoint",
        "operation",
        ecs::FILE_NAME,
        "assigned_addr",
        "host_name",
        "host",
        "name",
    ];
    into.clear();
    into.push_str(if log.is_empty() { ZEEK } else { log });
    let get = |name| event.field(name).unwrap_or("");
    let mut add = |before: &str, what: &str| {
        if !what.is_empty() && into.len() + before.len() + what.len() <= MAX_MESSAGE {
            into.push_str(before);
            into.push_str(what);
        }
    };
    add(" ", get(ecs::SOURCE_IP));
    add(" to ", get(ecs::DESTINATION_IP));
    add(" port ", get(ecs::DESTINATION_PORT));
    for name in ABOUT {
        // Of DNS that is always the same.
        if log != "dns" || name != ecs::NETWORK_TRANSPORT {
            add(" ", get(name));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_is_known_by_its_file() {
        for (path, want) in [
            ("/opt/zeek/logs/current/dns.log", Some(("dns", ITS))),
            (
                "/nsm/bro/logs/current/smb_files.log",
                Some(("smb_files", ITS)),
            ),
            (
                "/var/log/zeek/conn.10:00:00-11:00:00.log",
                Some(("conn", ITS)),
            ),
            (
                "/opt/zeek/logs/json_streaming_conn.1.log",
                Some(("conn", ITS)),
            ),
            ("/var/log/app/dns.log", Some(("dns", 0))),
            ("/var/log/zeek-old/dns.log", Some(("dns", 0))),
            ("/opt/zeek/logs/current/DNS queries.log", None),
            ("/opt/zeek/logs/current/dns.log.gz", None),
            ("/opt/zeek/logs/current/dns", None),
            ("dns.log", None),
        ] {
            assert_eq!(log_in(path), want, "{path}");
        }
    }
}
