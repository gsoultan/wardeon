// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::cell::RefCell;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixListener;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use wardeon_core::json::{self, Spare, Value};

use super::*;

const ID: &str = "7db214202aee54989d3e56c69b71d8bcfff26b9b4db44386e4bebc13ad974b67";
const OTHER: &str = "3fa1f9e86dcba9178400c847454c86dcb8e71c26b55c4d65c6face484ee3be32";

/// What Docker answers, and what it was asked.
#[derive(Default)]
struct Said {
    answers: Vec<(String, String)>,
    asked: RefCell<Vec<String>>,
}

impl Said {
    fn of(id: &str, about: &str) -> Said {
        let mut said = Said::default();
        said.add(&format!("/containers/{id}/json"), about);
        said
    }

    fn add(&mut self, what: &str, answer: &str) {
        self.answers.push((what.to_owned(), answer.to_owned()));
    }
}

impl Ask for Said {
    fn ask(&self, what: &str) -> Option<String> {
        self.asked.borrow_mut().push(what.to_owned());
        let found = self.answers.iter().find(|(w, _)| w == what);
        found.map(|(_, a)| a.clone())
    }
}

/// An event as Docker 29 writes it.
fn event(action: &str, id: &str, more: &str, nanos: i64) -> String {
    format!(
        r#"{{"Type":"container","Action":{action:?},"Actor":{{"ID":"{id}","Attributes":{{"a.b":"c","image":"busybox","name":"shop"{more}}}}},"scope":"local","time":{},"timeNano":{nanos}}}"#,
        nanos / 1_000_000_000
    )
}

/// The members of a line.
fn members(line: &str) -> Vec<(String, String)> {
    let mut all = Vec::new();
    assert!(line.ends_with("}\n"), "{line}");
    let rest = json::object(line.trim_end(), true, &mut Spare::default(), |n, v| {
        all.push((
            n.to_owned(),
            match v {
                Value::Text(t) => t.to_owned(),
                Value::Number(t) => t.to_owned(),
                other => format!("{other:?}"),
            },
        ));
    });
    assert_eq!(rest, Ok(""), "{line}");
    all
}

fn get(line: &str, name: &str) -> String {
    let all = members(line);
    let found = all.into_iter().find(|(n, _)| n == name);
    found.map(|(_, v)| v).unwrap_or_default()
}

/// What is said of one event.
fn said(docker: &Said, event: &str) -> Option<String> {
    Teller::default().tell(event, 0, docker).map(str::to_owned)
}

#[test]
fn what_happens_to_a_container_is_one_sentence() {
    let docker = Said::default();
    for (action, more, want) in [
        (
            "die",
            r#","exitCode":"137""#,
            "Container shop ended with code 137",
        ),
        ("oom", "", "Container shop had no memory left"),
        (
            "rename",
            r#","oldName":"/front""#,
            "Container front is called shop now",
        ),
        (
            "commit",
            r#","imageRef":"stolen:latest""#,
            "Container shop was saved as image stolen:latest",
        ),
        (
            "archive-path",
            "",
            "Files were copied out of container shop",
        ),
        (
            "extract-to-dir",
            "",
            "Files were copied into container shop",
        ),
        ("export", "", "All files were copied out of container shop"),
        (
            "health_status: unhealthy",
            "",
            "Container shop says that it is not well",
        ),
        ("destroy", "", "Container shop was removed"),
        ("exec_start: sh ", "", "In container shop was run: sh"),
        (
            "start",
            "",
            "Container shop was started from image busybox; Docker did not say how it is set up",
        ),
    ] {
        let line = said(&docker, &event(action, ID, more, 7)).unwrap();
        assert_eq!(get(&line, "message"), want);
        let word = action.split(':').next().unwrap();
        assert_eq!(get(&line, "event.action"), word);
        assert_eq!(get(&line, "container.id"), ID);
        assert_eq!(get(&line, "container.name"), "shop");
        assert_eq!(get(&line, "container.image.name"), "busybox");
        assert_eq!(get(&line, "@timestamp"), "7");
    }
    // What goes with those, or is no news.
    for action in [
        "create",
        "exec_create: sh ",
        "exec_die",
        "kill",
        "stop",
        "pause",
        "attach",
        "resize",
        "top",
        "health_status: healthy",
        "nosuch",
        "",
    ] {
        assert_eq!(said(&docker, &event(action, ID, "", 7)), None, "{action}");
    }
}

#[test]
fn images_and_plugins_are_told_and_networks_are_not() {
    let docker = Said::default();
    let of = |kind: &str, action: &str| {
        format!(
            r#"{{"Type":"{kind}","Action":"{action}","Actor":{{"ID":"nginx:1","Attributes":{{"name":"nginx"}}}},"timeNano":7}}"#
        )
    };
    let line = said(&docker, &of("image", "pull")).unwrap();
    assert_eq!(get(&line, "message"), "Image nginx:1 was fetched");
    assert_eq!(get(&line, "container.image.name"), "nginx:1");
    let line = said(&docker, &of("plugin", "enable")).unwrap();
    assert_eq!(
        get(&line, "message"),
        "Plugin nginx of Docker was turned on"
    );
    for (kind, action) in [
        ("image", "tag"),
        ("network", "connect"),
        ("volume", "create"),
    ] {
        assert_eq!(said(&docker, &of(kind, action)), None);
    }
}

/// What Docker 29 said of a container with everything, shortened.
const ALL: &str = r#"{"Id":"7db2","Name":"/bad","HostConfig":{"Binds":["/:/host"],"NetworkMode":"host","Privileged":true,"PidMode":"host","IpcMode":"private","CapAdd":["CAP_SYS_ADMIN","net_raw"],"CapDrop":null,"SecurityOpt":["seccomp=unconfined","label=disable"],"Devices":[{"PathOnHost":"/dev/sda","PathInContainer":"/dev/sda","CgroupPermissions":"rwm"}]},"Mounts":[{"Type":"bind","Source":"/","Destination":"/host","Mode":"","RW":true,"Propagation":"rslave"},{"Type":"bind","Source":"/var/run/docker.sock","Destination":"/var/run/docker.sock","Mode":"ro","RW":false},{"Type":"volume","Name":"data","Source":"/var/lib/docker/volumes/data/_data","Destination":"/data","RW":true},{"Type":"tmpfs","Source":"","Destination":"/tmp","RW":true}],"Config":{"User":"","Labels":{"HostConfig.Privileged":"false"}}}"#;

#[test]
fn what_a_container_has_of_its_host_is_told_when_it_begins() {
    let docker = Said::of(ID, ALL);
    let line = said(&docker, &event("start", ID, "", 7)).unwrap();
    assert!(get(&line, "message").ends_with("busybox, with all the rights of this host"));
    for (name, want) in [
        ("container.security_context.privileged", "true"),
        (
            "container.mounts",
            "/:/host, /var/run/docker.sock:/var/run/docker.sock:ro",
        ),
        ("container.host.namespaces", "network, pid"),
        ("container.capabilities", "NET_RAW, SYS_ADMIN"),
        ("container.devices", "/dev/sda"),
        // Docker itself added the other one.
        ("container.security_options", "seccomp=unconfined"),
    ] {
        assert_eq!(get(&line, name), want, "{name}");
    }
    let plain = Said::of(ID, r#"{"HostConfig":{"Privileged":false,"CapAdd":null}}"#);
    let line = said(&plain, &event("start", ID, "", 7)).unwrap();
    assert_eq!(
        get(&line, "message"),
        "Container shop was started from image busybox"
    );
    assert_eq!(members(&line).len(), 6, "{line}");
}

/// The mounts of a container with `list` of them.
fn mounts(docker: &mut Said, list: &str) -> String {
    docker.add(
        &format!("/containers/{ID}/json"),
        &format!(r#"{{"Mounts":[{list}]}}"#),
    );
    let line = said(docker, &event("start", ID, "", 7)).unwrap();
    get(&line, "container.mounts")
}

/// A volume can be made that is a folder of the host, and is no `bind` then.
#[test]
fn a_volume_that_is_the_host_is_seen_for_what_it_is() {
    for device in ["/", "//", "/.", "/./"] {
        let mut docker = Said::default();
        let volume = format!(
            r#"{{"Name":"sly","Driver":"local","Options":{{"device":"{device}","o":"bind","type":"none"}}}}"#
        );
        docker.add("/volumes/sly", &volume);
        let list = r#"{"Type":"volume","Name":"sly","Source":"/var/lib/docker/volumes/sly/_data","Destination":"/x/","RW":true}"#;
        assert_eq!(mounts(&mut docker, list), "/:/x", "{device}");
    }
    // What is asked is never what somebody put in a name.
    let mut docker = Said::default();
    let list = r#"{"Type":"volume","Name":"../containers/x/json?","Destination":"/x","RW":true}"#;
    assert_eq!(mounts(&mut docker, list), "");
    assert_eq!(docker.asked.borrow().len(), 1);
}

#[test]
fn nothing_but_an_id_is_asked_about() {
    let long = "a".repeat(65);
    for id in ["", "../volumes/x", "a/json HTTP/1.0", "7db2?x", &long] {
        let docker = Said::default();
        assert!(said(&docker, &event("start", id, "", 7)).is_some());
        assert_eq!(docker.asked.borrow().len(), 0, "{id}");
    }
}

/// Otherwise whoever starts a container adds some with long names.
#[test]
fn many_mounts_do_not_hide_the_one_that_matters() {
    let long = "x".repeat(200);
    let mut list = String::new();
    for i in 0..1000 {
        list.push_str(&format!(
            r#"{{"Type":"bind","Source":"/srv/{i}{long}","Destination":"/a","RW":true}},"#
        ));
    }
    list.push_str(r#"{"Type":"bind","Source":"/","Destination":"/host","RW":true}"#);
    let told = mounts(&mut Said::default(), &list);
    assert!(told.starts_with("/:/host, "), "{told}");
    assert!(told.len() <= crate::container_setup::MAX_LIST_BYTES);
    // Nor does one with a comma look like two.
    let list = r#"{"Type":"bind","Source":"/srv/a, /b","Destination":"/a","RW":true}"#;
    assert_eq!(mounts(&mut Said::default(), list), "/srv/a; /b:/a");
}

#[test]
fn nor_do_many_rights_and_options_hide_one() {
    let many = r#""NET_RAW","#.repeat(1000);
    let labels = format!(r#""label=level:{}","#, "s".repeat(90)).repeat(3)
        + &(0..50)
            .map(|i| format!(r#""label=level:{i:0>90}","#))
            .collect::<String>();
    let about = format!(
        r#"{{"HostConfig":{{"CapAdd":[{many}"SYS_ADMIN"],"SecurityOpt":[{labels}"apparmor=unconfined"]}}}}"#
    );
    let line = said(&Said::of(ID, &about), &event("start", ID, "", 7)).unwrap();
    assert_eq!(get(&line, "container.capabilities"), "NET_RAW, SYS_ADMIN");
    let options = get(&line, "container.security_options");
    assert!(
        options.starts_with("apparmor=unconfined, label="),
        "{options}"
    );
}

/// Docker runs it every few seconds, for as long as the container lives.
#[test]
fn what_looks_whether_a_container_is_well_is_not_told() {
    for (test, run) in [
        (
            r#"["CMD-SHELL","curl -f http://localhost/ || exit 1"]"#,
            "/bin/sh -c curl -f http://localhost/ || exit 1",
        ),
        (r#"["CMD","pg_isready"]"#, "pg_isready "),
        (r#"["CMD","redis-cli","ping"]"#, "redis-cli ping"),
    ] {
        let about = format!(r#"{{"Config":{{"Healthcheck":{{"Test":{test},"Interval":2}}}}}}"#);
        let docker = Said::of(ID, &about);
        let mut teller = Teller::default();
        for i in 1..10 {
            let same = event(&format!("exec_start: {run}"), ID, "", i);
            assert_eq!(teller.tell(&same, 0, &docker), None, "{run}");
        }
        assert_eq!(docker.asked.borrow().len(), 1, "it is asked about once");
        let other = event("exec_start: sh", ID, "", 20);
        assert!(teller.tell(&other, 0, &docker).is_some());
        // Of another container it is not that.
        let elsewhere = event(&format!("exec_start: {run}"), OTHER, "", 21);
        assert!(teller.tell(&elsewhere, 0, &docker).is_some());
    }
    let own =
        r#"{"Config":{"Shell":["/bin/ash","-ec"],"Healthcheck":{"Test":["CMD-SHELL","true"]}}}"#;
    let docker = Said::of(ID, own);
    assert_eq!(
        said(&docker, &event("exec_start: /bin/ash -ec true", ID, "", 7)),
        None
    );
    assert!(said(&docker, &event("exec_start: /bin/sh -c true", ID, "", 7)).is_some());
    // And one that was turned off is none.
    let none = Said::of(ID, r#"{"Config":{"Healthcheck":{"Test":["NONE"]}}}"#);
    assert!(said(&none, &event("exec_start: ", ID, "", 7)).is_some());
}

/// `docker run --rm --privileged` may be over before anybody can ask.
#[test]
fn a_container_that_is_gone_again_was_looked_at_when_it_was_made() {
    let mut teller = Teller::default();
    let there = Said::of(ID, ALL);
    assert_eq!(teller.tell(&event("create", ID, "", 7), 0, &there), None);
    let gone = Said::default();
    let line = teller.tell(&event("start", ID, "", 8), 0, &gone).unwrap();
    assert_eq!(get(line, "container.security_context.privileged"), "true");
}

#[test]
fn only_so_many_containers_are_remembered() {
    let mut teller = Teller::default();
    let docker = Said::default();
    for i in 0..3000 {
        let id = format!("{i:064x}");
        assert!(
            teller
                .tell(&event("exec_start: sh", &id, "", i + 1), 0, &docker)
                .is_some()
        );
    }
    assert!(format!("{teller:?}").matches("Known {").count() <= 1024);
}

/// The line has to fit in what the agent reads as one, or it is not read.
#[test]
fn no_line_is_longer_than_the_agent_reads() {
    let wild = "\\u0001\\\"".repeat(40_000);
    let text = format!(
        r#"{{"Type":"container","Action":"exec_start: {wild}","Actor":{{"ID":"{wild}","Attributes":{{"image":"{wild}","name":"{wild}","exitCode":"{wild}","oldName":"{wild}","imageRef":"{wild}"}}}},"timeNano":7}}"#
    );
    let line = said(&Said::default(), &text).unwrap();
    assert!(line.len() < 16 * 1024, "{}", line.len());
    assert!(get(&line, "process.command_line").starts_with("\u{1}\""));
    assert!(!line.trim_end().contains('\n'));
}

#[test]
fn broken_events_are_told_and_never_a_panic() {
    let docker = Said::of(ID, ALL);
    let whole = event("start", ID, "", 7);
    for end in 0..whole.len() {
        let line = said(&docker, &whole[..end]).unwrap();
        assert_eq!(get(&line, "event.action"), "unreadable");
    }
    for end in 0..ALL.len() {
        let docker = Said::of(ID, &ALL[..end]);
        assert!(said(&docker, &whole).is_some());
    }
}

/// A Docker that gives each of `answers` to one who asks and hangs up. Gives
/// what it was asked.
fn listening(answers: Vec<Vec<u8>>) -> (PathBuf, JoinHandle<Vec<String>>) {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let at = std::env::temp_dir().join(format!("wardeon-docker-{}-{n}", std::process::id()));
    let _ = std::fs::remove_file(&at);
    let listener = UnixListener::bind(&at).unwrap();
    let asked = std::thread::spawn(move || {
        let mut asked = Vec::new();
        for answer in answers {
            let (stream, _) = listener.accept().unwrap();
            let mut from = BufReader::new(stream);
            let mut line = String::new();
            from.read_line(&mut line).unwrap();
            asked.push(line.trim_end().to_owned());
            from.read_line(&mut line).unwrap();
            // It may have been enough for who asked.
            let _ = from.get_mut().write_all(&answer);
        }
        asked
    });
    (at, asked)
}

fn ok(body: &str) -> Vec<u8> {
    format!("HTTP/1.0 200 OK\r\nServer: Docker/29\r\n\r\n{body}").into_bytes()
}

#[test]
fn what_docker_tells_is_written_and_goes_on_where_it_was() {
    let first = event("die", ID, r#","exitCode":"1""#, 1_000_000_005);
    let second = event("oom", ID, "", 1_000_000_009);
    let long = event(
        "die",
        ID,
        &format!(r#","l":"{}""#, "x".repeat(2 * MAX_EVENT_BYTES)),
        1_000_000_006,
    );
    let (at, asked) = listening(vec![
        ok(&format!("{first}\n{long}\n{second}\n")),
        ok(&format!(
            "{second}\n{}\n",
            event("export", ID, "", 2_000_000_000)
        )),
    ]);
    let seen = at.with_extension("seen");
    let docker = Docker::new(at.clone());
    let mut out = Vec::new();
    // It ends with an error, so that it is started again.
    let e = run(&docker, Some(&seen), &mut out).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
    assert_eq!(std::fs::read_to_string(&seen).unwrap(), "1000000009");
    run(&docker, Some(&seen), &mut out).unwrap_err();
    let out = String::from_utf8(out).unwrap();
    let told: Vec<_> = out
        .lines()
        .map(|l| get(&format!("{l}\n"), "event.action"))
        .collect();
    assert_eq!(told, ["die", "unreadable", "oom", "export"]);
    assert_eq!(
        asked.join().unwrap(),
        [
            "GET /events?since=0.000000001 HTTP/1.0",
            "GET /events?since=1.000000009 HTTP/1.0"
        ]
    );
    let _ = std::fs::remove_file(at);
    let _ = std::fs::remove_file(seen);
}

#[test]
fn a_docker_that_refuses_or_is_none_is_an_error_that_says_so() {
    let no = b"HTTP/1.0 400 Bad Request\r\n\r\n{\"message\":\"client version is too old\"}";
    let endless = format!("HTTP/1.0 200 OK\r\n{}", "a: b\r\n".repeat(1000));
    let (at, asked) = listening(vec![
        no.to_vec(),
        b"SSH-2.0-OpenSSH".to_vec(),
        endless.into_bytes(),
        vec![b'x'; 100_000],
    ]);
    let docker = Docker::new(at.clone());
    for want in [
        "client version is too old",
        "not HTTP",
        "no end to its headers",
        "not HTTP",
    ] {
        let e = docker.events(1).unwrap_err().to_string();
        assert!(e.contains(want), "{e}");
    }
    asked.join().unwrap();
    std::fs::remove_file(&at).unwrap();
    let e = docker.events(1).unwrap_err().to_string();
    assert!(e.contains(at.to_str().unwrap()), "{e}");
}

#[test]
fn a_docker_that_does_not_answer_is_not_waited_for() {
    let at = std::env::temp_dir().join(format!("wardeon-docker-{}-quiet", std::process::id()));
    let _ = std::fs::remove_file(&at);
    let _listener = UnixListener::bind(&at).unwrap();
    let docker = Docker::new(at.clone()).patient(Duration::from_millis(50));
    let began = Instant::now();
    assert_eq!(docker.ask("/containers/a/json"), None);
    assert!(docker.events(1).is_err());
    assert!(began.elapsed() < Duration::from_secs(3));
    let _ = std::fs::remove_file(at);
}

#[test]
fn the_setting_says_where_docker_is() {
    assert_eq!(socket(None), Ok(Some(SOCKET.into())));
    assert_eq!(socket(Some(" on ")), Ok(Some(SOCKET.into())));
    assert_eq!(socket(Some("off")), Ok(None));
    assert_eq!(
        socket(Some("/run/other.sock")),
        Ok(Some("/run/other.sock".into()))
    );
    assert!(socket(Some("docker.sock")).is_err());
}
