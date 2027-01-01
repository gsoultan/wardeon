// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Programs that send events over HTTP with an agent's key, from what is on
//! the wire to the alert.

use kinetio_http::compress::{Deflater, gzip};

use super::*;

/// What was answered: the status, and the whole of it.
fn told(res: &[u8]) -> (u16, String) {
    let text = String::from_utf8_lossy(res).into_owned();
    let status = text.get(9..12).and_then(|s| s.parse().ok());
    (status.unwrap_or(0), text)
}

fn body(text: &str) -> &str {
    text.split_once("\r\n\r\n").unwrap().1
}

fn packed(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    gzip(&mut Deflater::new(), text, &mut out);
    out
}

impl Running {
    /// What the program web-01 is told when it sends this to `path`.
    fn sends(&self, path: &str, more: &str, what: &[u8]) -> (u16, String) {
        let who = format!("{}{more}", bearer("web-01"));
        told(&self.post_as(&who, path, "json", what))
    }

    fn stored(&self, query: &str) -> Vec<(String, String)> {
        let mut all = self.search(query, 100);
        all.sort_by_key(|e| e.id);
        let all = all.into_iter().map(|e| (e.source, e.message));
        all.collect()
    }
}

#[test]
fn what_a_program_sends_raises_alerts() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let now = state::now() / SEC;
    let line = |n: i64| {
        format!(
            r#"{{"date":{}.5,"log":"Failed password for root from 203.0.113.7 port 22 ssh2","ident":"sshd","syslog_identifier":"sshd"}}"#,
            now - 20 + n
        )
    };
    let lines: Vec<_> = (0..10).map(line).collect();
    let list = format!("[{}]", lines.join(","));
    let more = "user-agent: Fluent-Bit\r\n";
    let (status, text) = hub.sends("/intake", more, list.as_bytes());
    assert_eq!((status, body(&text)), (200, r#"{"accepted":10}"#));

    let found = hub.search("source=sshd source.ip=203.0.113.7", 100);
    assert_eq!(found.len(), 10);
    // Who has the key is the host, unless the program says another.
    assert!(found.iter().all(|e| field(e, "host.name") == "web-01"));
    assert!(
        found
            .iter()
            .all(|e| (now - 20..now).contains(&(e.time_unix_nanos / SEC)))
    );
    let alerts = hub.alerts();
    let about = |a: &pb::Alert| a.about.iter().any(|f| f.value == "203.0.113.7");
    assert!(
        alerts
            .iter()
            .any(|a| a.senders == ["web-01"] && about(a) && a.count == 10),
        "{alerts:?}"
    );

    let agents: pb::ListAgentsResponse = hub.call(AGENTS, b"").unwrap();
    let web = agents.agents.iter().find(|a| a.name == "web-01").unwrap();
    assert_eq!((web.events, web.state), (10, pb::AgentState::Reporting));
    assert_eq!(web.client, "Fluent-Bit");
}

#[test]
fn a_program_shows_its_key_the_way_it_can() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let basic = crate::secret::base64(format!("any:{}", key("web-02")).as_bytes());
    for who in [
        format!("Bearer {}", key("web-02")),
        format!("bearer  {}", key("web-02")),
        format!("Splunk {}", key("web-02")),
        format!("Basic {basic}"),
    ] {
        let header = format!("authorization: {who}\r\n");
        let res = told(&hub.post_as(&header, "/intake", "json", br#"{"msg":"known"}"#));
        assert_eq!(res.0, 200, "{who}: {}", res.1);
    }
    assert_eq!(hub.search("host.name=web-02", 100).len(), 4);

    let (strangers, _) = hub.access.strangers();
    for (who, status, code) in [
        (String::new(), 401, 2),
        (format!("authorization: {}\r\n", key("web-02")), 401, 2),
        (
            format!("authorization: Digest {}\r\n", key("web-02")),
            401,
            2,
        ),
        ("authorization: Basic ???\r\n".to_owned(), 401, 2),
        ("authorization: Bearer x\r\n".to_owned(), 403, 4),
        // Who is signed in is a person, and a page of another site could
        // have them send this.
        (hub.session.clone(), 401, 2),
    ] {
        for path in ["/intake", "/gelf", "/services/collector/event"] {
            let res = told(&hub.post_as(&who, path, "json", br#"{"msg":"stranger"}"#));
            assert_eq!(res.0, status, "{who} {}", res.1);
            assert!(body(&res.1).contains(&format!(r#""code":{code}}}"#)));
        }
    }
    assert_eq!(hub.access.strangers().0, strangers + 18);
    assert_eq!(hub.search("stranger", 100).len(), 0);
}

#[test]
fn docker_and_others_find_a_splunk_collector() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let ask = |method: &str, path: &str| {
        let req = format!("{method} {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
        told(&hub.send(req.as_bytes()))
    };
    // What Docker asks before it starts a container.
    assert_eq!(ask("OPTIONS", "/services/collector/event/1.0").0, 200);
    for path in [
        "/services/collector/health",
        "/services/collector/health/1.0",
    ] {
        let (status, text) = ask("GET", path);
        assert_eq!(
            (status, body(&text)),
            (200, r#"{"text":"HEC is healthy","code":17}"#)
        );
    }

    let time = state::now() / SEC - 5;
    let sent = format!(
        r#"{{"event":{{"line":"203.0.113.9 - - [01/Jan/2027:10:00:00 +0000] \"GET /etc/passwd HTTP/1.1\" 404 5 \"-\" \"x\"","source":"stdout","tag":"front"}},"time":"{time}.000","host":"node-1"}}{{"event":"plain","time":{time},"host":"node-2","sourcetype":"shop"}}"#
    );
    let gz = "content-encoding: gzip\r\n";
    for path in [
        "/services/collector",
        "/services/collector/event",
        "/services/collector/event/1.0",
    ] {
        let res = hub.sends(path, gz, &packed(sent.as_bytes()));
        assert_eq!(
            (res.0, body(&res.1)),
            (200, r#"{"text":"Success","code":0}"#)
        );
    }
    let web = hub.search("source=web.access host.name=node-1", 100);
    assert_eq!(web.len(), 3);
    let first = web.first().unwrap();
    assert_eq!(field(first, "source.ip"), "203.0.113.9");
    assert_eq!(field(first, "service.name"), "front");
    assert_eq!(
        hub.search("host.name=node-2 event.dataset=shop", 9).len(),
        3
    );

    let raw = "/services/collector/raw?host=box%201&sourcetype=shop&source=%2Fvar%2Flog%2Fa.log";
    assert_eq!(hub.sends(raw, "", b"one\ntwo\n").0, 200);
    let of = hub.search("host.name=\"box 1\" log.file.path=\"/var/log/a.log\"", 9);
    assert_eq!(of.len(), 2);

    // Not everything is UTF-8, and the address says nothing of this.
    assert_eq!(
        hub.sends("/intake?host=x", "", b"caf\xe9\xff is \xc3\xa9t\xc3")
            .0,
        200
    );
    let found = hub.stored("host.name=web-01 caf??");
    assert_eq!(found, [("file".to_owned(), "caf?? is \u{e9}t?".to_owned())]);

    let (status, text) = hub.sends("/services/collector/event", "", b"");
    assert_eq!(
        (status, body(&text)),
        (400, r#"{"text":"No data","code":5}"#)
    );
}

#[test]
fn what_is_packed_wrong_or_too_large_is_not_taken() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let gz = "content-encoding: gzip\r\n";
    let gelf = br#"{"version":"1.1","host":"web-9","short_message":"up","level":6}"#;
    // Some do not say that it is packed.
    for more in [gz, ""] {
        assert_eq!(hub.sends("/gelf", more, &packed(gelf)).0, 202);
    }
    let up = || ("json".to_owned(), "up".to_owned());
    assert_eq!(hub.stored("host.name=web-9"), [up(), up()]);

    let whole = packed(gelf);
    let cut = whole.get(..whole.len() - 9).unwrap();
    for (more, what, status) in [
        (gz, cut, 400),
        (gz, gelf.as_slice(), 400),
        ("content-encoding: zstd\r\n", gelf, 415),
        // Four KiB that unpack to more than four MiB.
        (gz, &packed(&vec![b'x'; (4 << 20) + 1]), 413),
        ("", &vec![b'x'; (4 << 20) + 1], 413),
    ] {
        let res = hub.sends("/gelf", more, what);
        assert_eq!(res.0, status, "{}", res.1);
    }
    // One that says so is not waited for.
    let claim = format!(
        "POST /intake HTTP/1.1\r\nhost: x\r\n{}content-length: 5000000\r\nexpect: 100-continue\r\n\r\n",
        bearer("web-01")
    );
    let (_, text) = told(&hub.send(claim.as_bytes()));
    let after = text.strip_prefix("HTTP/1.1 100 Continue\r\n\r\n");
    assert!(after.unwrap().starts_with("HTTP/1.1 413 "), "{text}");
    // Nor is one that does not.
    let mut long = format!(
        "POST /intake HTTP/1.1\r\nhost: x\r\n{}transfer-encoding: chunked\r\n\r\n",
        bearer("web-01")
    )
    .into_bytes();
    for _ in 0..70 {
        long.extend_from_slice(b"10000\r\n");
        long.extend_from_slice(&[b'x'; 1 << 16]);
        long.extend_from_slice(b"\r\n");
    }
    assert_eq!(told(&hub.send(&long)).0, 413);
    assert_eq!(hub.search("host.name=web-01", 100).len(), 0);
}

#[test]
fn a_large_body_is_stored_in_pieces() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let n = 30_000;
    let mut all = String::new();
    for i in 0..n {
        all.push_str(&format!("{{\"msg\":\"m{i}\",\"n\":{i}}}\n"));
    }
    let (status, text) = hub.sends("/intake", "", all.as_bytes());
    assert_eq!((status, body(&text)), (200, r#"{"accepted":30000}"#));
    assert_eq!(hub.status().events_stored, n);
    for i in [0, 8191, 8192, 29_999] {
        assert_eq!(hub.search(&format!("n={i}"), 9).len(), 1, "{i}");
    }
}

/// One that sends slowly, by design or not, holds what it sent for so long
/// and no longer, and no sender takes the place of all others.
#[test]
fn who_sends_slowly_does_not_keep_others_out() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let part = vec![b'x'; (4 << 20) - 1];
    let mut slow = Vec::new();
    for _ in 0..3 {
        let mut c = TcpStream::connect(&hub.addr).unwrap();
        let head = format!(
            "POST /intake HTTP/1.1\r\nhost: x\r\n{}content-length: {}\r\nconnection: close\r\n\r\n",
            bearer("web-01"),
            4 << 20
        );
        c.write_all(head.as_bytes()).unwrap();
        // One of them is turned away before it has sent all of this.
        let _ = c.write_all(&part);
        slow.push(c);
    }
    let who = bearer("web-02");
    let other = hub.post_as(&who, "/intake", "json", &vec![b'z'; 1 << 20]);
    assert_eq!(told(&other).0, 200);

    let mut answers = Vec::new();
    for mut c in slow {
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        answers.push(told(&out));
    }
    answers.sort();
    let statuses: Vec<u16> = answers.iter().map(|a| a.0).collect();
    assert_eq!(statuses, [408, 408, 503]);
    let busy = &answers.last().unwrap().1;
    assert!(busy.contains("retry-after: 5\r\n"), "{busy}");
    assert_eq!(hub.sends("/intake", "", &vec![b'y'; 1 << 20]).0, 200);
}
