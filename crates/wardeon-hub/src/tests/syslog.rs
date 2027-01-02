// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Devices that send their log as syslog, from the wire to the alert.

use std::net::UdpSocket;

use kinetio_http_tls::{ClientConfig as TlsClient, Connection};
use pb::{DeviceState, SyslogTransport as Way};

use super::*;
use crate::syslog::{cut, zipped};

const LIST: &str = "/wardeon.v1.DeviceService/ListDevices";
const ADD: &str = "/wardeon.v1.DeviceService/AddDevice";
const CHANGE: &str = "/wardeon.v1.DeviceService/ChangeDevice";
const REMOVE: &str = "/wardeon.v1.DeviceService/RemoveDevice";

/// Each is a computer of its own to the hub.
const FIREWALL: &str = "127.0.0.2";
const SWITCH: &str = "127.0.0.3";

/// A hub that listens to devices, and where.
struct Listening {
    hub: Running,
    syslog: String,
    tls: String,
    netflow: String,
}

fn listening(dir: &Dir) -> Listening {
    let [syslog, tls, netflow] = [(); 3].map(|()| free_address());
    let hub = Running::with(dir, |n| match n {
        "WARDEON_HUB_SYSLOG" => Some(syslog.clone()),
        "WARDEON_HUB_SYSLOG_TLS" => Some(tls.clone()),
        "WARDEON_HUB_NETFLOW" => Some(netflow.clone()),
        "WARDEON_HUB_SYSLOG_TLS_CERT" => Some(fixture("hub.pem")),
        "WARDEON_HUB_SYSLOG_TLS_KEY" => Some(fixture("hub.key")),
        _ => None,
    });
    Listening {
        hub,
        syslog,
        tls,
        netflow,
    }
}

fn device(name: &str, from: &[&str], minutes: u32) -> pb::DeviceSettings {
    pb::DeviceSettings {
        name: name.into(),
        from: from.iter().map(|f| (*f).to_owned()).collect(),
        silent_after_minutes: minutes,
        relay: false,
    }
}

/// Looks until `done` or for five seconds.
fn soon(mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}

impl Listening {
    fn add(&self, name: &str, from: &[&str]) -> Result<pb::AddDeviceResponse, String> {
        let device = Some(device(name, from, 0));
        let req = pb::AddDeviceRequest { device };
        self.hub.call(ADD, &req.encode_to_vec())
    }

    fn remove(&self, name: &str) -> Result<pb::RemoveDeviceResponse, String> {
        let req = pb::RemoveDeviceRequest { name: name.into() };
        self.hub.call(REMOVE, &req.encode_to_vec())
    }

    fn list(&self) -> pb::ListDevicesResponse {
        self.hub.call(LIST, b"").unwrap()
    }

    fn lines(&self, name: &str) -> u64 {
        let all = self.list().devices;
        let d = all.iter().find(|d| {
            let settings = d.settings.as_ref();
            settings.is_some_and(|s| s.name == name)
        });
        d.map_or(0, |d| d.lines)
    }

    /// What is stored of `host`, oldest first, once it is `n` events.
    fn stored(&self, host: &str, n: usize) -> Vec<String> {
        let mut got = Vec::new();
        soon(|| {
            got = self.hub.search(&format!("host.name={host}"), 500);
            got.retain(|e| e.source != "wardeon.hub");
            got.len() >= n
        });
        got.sort_by_key(|e| e.id);
        got.into_iter().map(|e| e.message).collect()
    }

    fn connect(&self, from: &str) -> TcpStream {
        connect(&self.syslog, from)
    }

    /// Whether the hub ends this connection.
    fn ends(&self, c: &mut TcpStream) -> bool {
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // All it says is how TLS goes.
        loop {
            match read(c, &mut [0; 4096]) {
                Ok(0) => return true,
                Ok(_) => {}
                Err(e) => return e.kind() == std::io::ErrorKind::ConnectionReset,
            }
        }
    }
}

/// A connection to `to` from the address `from` of this computer.
fn connect(to: &str, from: &str) -> TcpStream {
    let from = format!("{from}:0").parse().unwrap();
    let c = kinetio::block_on(kinetio::net::TcpStream::connect_from(to, from));
    let c = TcpStream::from(c.unwrap());
    c.set_nonblocking(false).unwrap();
    c
}

/// Reads what there is, however often the system breaks that off: the ring
/// that made the connection still wakes this thread.
fn read(c: &mut TcpStream, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match c.read(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            got => return got,
        }
    }
}

fn guess(ip: &str) -> String {
    format!(
        "<185>date=2027-01-01 time=10:11:12 devname=\"fw\" devid=\"FG100F\" \
         logid=\"0100032002\" type=\"event\" subtype=\"system\" level=\"alert\" \
         vd=\"root\" logdesc=\"Admin login failed\" user=\"admin\" ui=\"ssh({ip})\" \
         method=\"ssh\" srcip={ip} dstip=10.0.0.1 action=\"login\" status=\"failed\" \
         reason=\"passwd_invalid\" msg=\"Administrator admin login failed from ssh({ip}) \
         because of invalid password\""
    )
}

#[test]
fn what_a_firewall_says_over_udp_raises_an_alert() {
    let dir = Dir::new();
    let l = listening(&dir);
    l.add("fw-1", &[FIREWALL]).unwrap();
    let s = UdpSocket::bind((FIREWALL, 0)).unwrap();
    for _ in 0..12 {
        let line = guess("203.0.113.7");
        s.send_to(line.as_bytes(), &l.syslog).unwrap();
    }
    assert_eq!(l.stored("fw-1", 12).len(), 12);
    let mut alerts = Vec::new();
    soon(|| {
        alerts = l.hub.alerts();
        !alerts.is_empty()
    });
    let about: Vec<_> = alerts.iter().flat_map(|a| &a.about).collect();
    assert!(about.iter().any(|f| f.value == "203.0.113.7"), "{alerts:?}");
    let told = l.list();
    let d = told.devices.first().unwrap();
    assert_eq!(d.settings, Some(device("fw-1", &[FIREWALL], 0)));
    assert_eq!((d.lines, d.lost, d.state), (12, 0, DeviceState::Reporting));
    assert_eq!(
        (&*d.over, &*d.kind),
        (&[Way::Udp][..], "Fortinet FortiGate")
    );
    assert_eq!((&*d.by, told.total), ("gembit", 1));
    assert_eq!((&told.listen, &told.listen_tls), (&l.syslog, &l.tls));
    let event = l.hub.search("host.name=fw-1", 1);
    let from = field(event.first().unwrap(), "log.source.address");
    assert_eq!(from, FIREWALL);
    // What the administrator calls it, and what it calls itself.
    let own = field(event.first().unwrap(), "observer.name");
    assert_eq!(own, "fw");
}

/// A device that says it is somebody else is not believed, unless it was
/// said to speak for others.
#[test]
fn only_a_relay_says_whose_its_lines_are() {
    let dir = Dir::new();
    let l = listening(&dir);
    l.add("fw-1", &[FIREWALL]).unwrap();
    let relay = pb::DeviceSettings {
        relay: true,
        ..device("relay-1", &[SWITCH], 0)
    };
    let add = pb::AddDeviceRequest {
        device: Some(relay.clone()),
    };
    l.hub
        .call::<pb::AddDeviceResponse>(ADD, &add.encode_to_vec())
        .unwrap();
    for from in [FIREWALL, SWITCH] {
        let s = UdpSocket::bind((from, 0)).unwrap();
        for line in ["<13>Jan  1 12:00:01 web-01 app: one", "<13>two"] {
            s.send_to(line.as_bytes(), &l.syslog).unwrap();
        }
    }
    assert_eq!(l.stored("fw-1", 2).len(), 2);
    assert_eq!(l.stored("web-01", 1).len(), 1);
    assert_eq!(l.stored("relay-1", 1), ["<13>two"]);
    let of = |sender: &str| l.hub.search(&format!("agent.name={sender}"), 9).len();
    assert_eq!((of("fw-1"), of("relay-1"), of("web-01")), (2, 2, 0));
    let told = l.list().devices;
    assert_eq!(told.last().unwrap().settings, Some(relay));
}

/// Anybody can send a line that says it is from the firewall.
#[test]
fn nobody_is_believed_who_was_not_added_or_is_no_longer() {
    let dir = Dir::new();
    let l = listening(&dir);
    l.add("fw-1", &[FIREWALL]).unwrap();
    let (fw, sw) = (
        UdpSocket::bind((FIREWALL, 0)).unwrap(),
        UdpSocket::bind((SWITCH, 0)).unwrap(),
    );
    let all = || l.list().unknown_lines;
    for _ in 0..3 {
        sw.send_to(guess("203.0.113.7").as_bytes(), &l.syslog)
            .unwrap();
    }
    assert!(soon(|| all() == 3));
    assert!(l.ends(&mut l.connect(SWITCH)), "nothing is read from it");
    let told = l.list();
    let who = told.unknown.first().unwrap();
    assert_eq!((&*who.address, who.lines, who.over), (SWITCH, 4, Way::Tcp));
    assert!(who.line.starts_with("<185>date=2027-01-01"), "{who:?}");
    assert_eq!((who.line.len(), &*who.kind), (256, "Fortinet FortiGate"));

    // Added, it is listened to at once, and is unknown no more.
    l.add("sw-1", &["127.0.0.3/32"]).unwrap();
    assert_eq!(l.list().unknown, []);
    sw.send_to(b"<134>from now on", &l.syslog).unwrap();
    assert_eq!(l.stored("sw-1", 1), ["<134>from now on"]);

    // And removed, no more.
    fw.send_to(b"<134>one", &l.syslog).unwrap();
    assert_eq!(l.stored("fw-1", 1), ["<134>one"]);
    let mut c = l.connect(FIREWALL);
    c.write_all(b"<134>two\n").unwrap();
    assert_eq!(l.stored("fw-1", 2).len(), 2);
    l.remove("fw-1").unwrap();
    fw.send_to(b"<134>three", &l.syslog).unwrap();
    assert!(soon(|| all() == 5));
    c.write_all(b"<134>four\n").unwrap();
    assert!(l.ends(&mut c), "nor over a connection it had");
    sw.send_to(b"<134>last", &l.syslog).unwrap();
    assert_eq!(l.stored("sw-1", 2).len(), 2);
    assert_eq!(l.stored("fw-1", 2), ["<134>one", "<134>two"]);
    let raised = l.hub.alerts();
    let removed = |a: &pb::Alert| a.title == "Device removed from Wardeon or changed";
    assert!(raised.iter().any(removed), "{raised:?}");
}

#[test]
fn lines_over_a_connection_are_told_apart() {
    let dir = Dir::new();
    let l = listening(&dir);
    l.add("fw-1", &[FIREWALL]).unwrap();
    l.add("sw-1", &[SWITCH]).unwrap();
    let mut c = l.connect(FIREWALL);
    c.write_all(b"<134>one\n<134>tw").unwrap();
    assert_eq!(l.stored("fw-1", 1), ["<134>one"]);
    c.write_all(b"o\n").unwrap();
    assert_eq!(l.stored("fw-1", 2), ["<134>one", "<134>two"]);
    // The end of it is the last of a line too.
    c.write_all(b"<134>three").unwrap();
    drop(c);
    assert_eq!(l.stored("fw-1", 3).last().unwrap(), "<134>three");

    let mut c = l.connect(SWITCH);
    c.write_all(b"12 <134>a\nb\nc\nd10 <134>after").unwrap();
    assert_eq!(l.stored("sw-1", 2), ["<134>a\nb\nc\nd", "<134>after"]);
    let over = |l: &Listening| l.list().devices.first().unwrap().over.clone();
    assert_eq!(over(&l), [Way::Tcp]);
}

/// What Docker sends of a container that wrote `line`.
fn docker(line: &str) -> String {
    format!(
        r#"{{"version":"1.1","host":"docker-1","short_message":{line:?},"level":6,"_command":"nginx -g","_container_id":"5b6e0a4f9c1d","_container_name":"shop","_image_name":"nginx:1","_tag":"5b6e0a4f9c1d"}}"#
    )
}

/// What a container says reaches the rules as if an agent had read it:
/// packed and in pieces over UDP, as Docker sends it, or over TCP with a zero
/// byte after each.
#[test]
fn what_containers_say_comes_as_gelf() {
    let dir = Dir::new();
    let l = listening(&dir);
    l.add("apps", &[FIREWALL]).unwrap();
    let relay = pb::DeviceSettings {
        relay: true,
        ..device("relay-1", &[SWITCH], 0)
    };
    let add = pb::AddDeviceRequest {
        device: Some(relay),
    };
    l.hub
        .call::<pb::AddDeviceResponse>(ADD, &add.encode_to_vec())
        .unwrap();
    let (apps, relay) = (
        UdpSocket::bind((FIREWALL, 0)).unwrap(),
        UdpSocket::bind((SWITCH, 0)).unwrap(),
    );
    let web = r#"203.0.113.7 - - [01/Jan/2027:10:59:59 +0000] "GET /x HTTP/1.1" 404 5 "-" "curl""#;
    let whole = zipped(docker(web).as_bytes());
    for (i, piece) in cut(1, &whole, 90).iter().enumerate() {
        assert!(i < 4);
        apps.send_to(piece, &l.syslog).unwrap();
        relay.send_to(piece, &l.syslog).unwrap();
    }
    for host in ["apps", "docker-1"] {
        assert_eq!(l.stored(host, 1), [web]);
        let e = l.hub.search(&format!("host.name={host}"), 1);
        let e = e.first().unwrap();
        assert_eq!(e.source, "web.access");
        assert_eq!(field(e, "source.ip"), "203.0.113.7");
        assert_eq!(field(e, "container.name"), "shop");
        assert_eq!(field(e, "image_name"), "nginx:1");
        let sender = if host == "apps" { "apps" } else { "relay-1" };
        assert_eq!(field(e, "agent.name"), sender);
    }
    let mut c = l.connect(FIREWALL);
    c.write_all(format!("{}\0{}\0", docker("two"), docker("three")).as_bytes())
        .unwrap();
    assert_eq!(l.stored("apps", 3), [web, "two", "three"]);
    // Longer than an event, and nothing after it is lost.
    let long = docker(&"x".repeat(40_000));
    for piece in cut(2, long.as_bytes(), 8192) {
        apps.send_to(&piece, &l.syslog).unwrap();
    }
    apps.send_to(long.as_bytes(), &l.syslog).unwrap();
    let all = l.stored("apps", 5);
    assert_eq!(all.last().map(String::len), Some(16 * 1024));
    assert_eq!(all.iter().filter(|m| m.starts_with("xx")).count(), 2);
    assert_eq!(
        l.hub.search("container.name=shop host.name=apps", 9).len(),
        5
    );
    let told = l.list().devices;
    assert!(
        told.iter().all(|d| d.kind == "GELF" && d.lost == 0),
        "{told:?}"
    );
}

/// A message of which a piece was lost on the way is told, and nobody has to
/// send anything more for that.
#[test]
fn a_message_with_a_piece_missing_is_told() {
    const TITLE: &str = "Log lines of devices were lost";
    let dir = Dir::new();
    let l = listening(&dir);
    l.add("apps", &[FIREWALL]).unwrap();
    let apps = UdpSocket::bind((FIREWALL, 0)).unwrap();
    let stranger = UdpSocket::bind((SWITCH, 0)).unwrap();
    let pieces = cut(1, docker("one").as_bytes(), 50);
    for piece in pieces.iter().skip(1) {
        apps.send_to(piece, &l.syslog).unwrap();
        stranger.send_to(piece, &l.syslog).unwrap();
    }
    apps.send_to(&[0x1f, 0x8b, 8, 0], &l.syslog).unwrap();
    let lost = || l.list().devices.first().unwrap().lost;
    assert!(soon(|| lost() == 1), "one is broken");
    let start = Instant::now();
    while lost() == 1 && start.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(start.elapsed() > Duration::from_secs(3), "the other waits");
    let mut alerts = Vec::new();
    soon(|| {
        alerts = l.hub.alerts();
        alerts.iter().any(|a| a.title == TITLE)
    });
    assert!(alerts.iter().any(|a| a.title == TITLE), "{alerts:?}");
    let told = l.list();
    assert_eq!(
        told.devices.first().map(|d| (d.lines, d.lost)),
        Some((2, 2))
    );
    let who = told.unknown.first().unwrap();
    assert_eq!((&*who.kind, who.lines), ("GELF", pieces.len() as u64 - 1));
    assert!(who.line.starts_with("GELF, packed or in pieces"), "{who:?}");
}

/// A line that waits for its end is stored after five seconds, and what
/// comes then is not lost.
#[test]
fn a_line_without_an_end_does_not_wait_for_the_next() {
    let dir = Dir::new();
    let l = listening(&dir);
    l.add("fw-1", &[FIREWALL]).unwrap();
    let mut c = l.connect(FIREWALL);
    c.write_all(b"<134>one").unwrap();
    let start = Instant::now();
    while l.stored("fw-1", 1).is_empty() && start.elapsed() < Duration::from_secs(15) {}
    let took = start.elapsed().as_secs();
    assert!((4..12).contains(&took), "{took} s for its end");
    c.write_all(b"\n<134>two\n").unwrap();
    assert_eq!(l.stored("fw-1", 2), ["<134>one", "<134>two"]);
}

/// TLS from a device, as one that knows the certificate of the hub.
struct Secret {
    tcp: TcpStream,
    tls: Connection,
}

impl Secret {
    fn open(l: &Listening, from: &str) -> Secret {
        let ca = std::fs::read_to_string(fixture("ca.pem")).unwrap();
        let config = TlsClient::with_roots_pem(&ca).unwrap();
        let tls = Connection::client(&config, "localhost").unwrap();
        let tcp = connect(&l.tls, from);
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut s = Secret { tcp, tls };
        s.flush();
        while s.tls.is_handshaking() {
            let mut buf = [0; 4096];
            let n = read(&mut s.tcp, &mut buf).unwrap();
            assert!(n > 0, "the hub gave up");
            s.tls.read_tls(buf.get(..n).unwrap()).unwrap();
            s.flush();
        }
        s
    }

    fn flush(&mut self) {
        let out = std::mem::take(self.tls.outgoing());
        self.tcp.write_all(&out).unwrap();
    }

    fn send(&mut self, text: &[u8]) {
        assert!(self.tls.write(text));
        self.flush();
    }
}

#[test]
fn lines_come_inside_tls_and_nothing_else_does() {
    let dir = Dir::new();
    let l = listening(&dir);
    l.add("fw-1", &[FIREWALL]).unwrap();
    let mut s = Secret::open(&l, FIREWALL);
    s.send(b"8 <134>one10 <13");
    assert_eq!(l.stored("fw-1", 1), ["<134>one"]);
    s.send(b"4>three");
    assert_eq!(l.stored("fw-1", 2), ["<134>one", "<134>three"]);
    let told = l.list();
    assert_eq!(told.devices.first().unwrap().over, [Way::Tls]);
    // Said goodbye to, and a last line without an end.
    let mut s = Secret::open(&l, FIREWALL);
    s.send(b"<134>four");
    s.tls.send_close_notify();
    s.flush();
    assert!(l.ends(&mut s.tcp));
    assert_eq!(l.stored("fw-1", 3).last().unwrap(), "<134>four");
    // In the clear, where TLS should be.
    let mut c = connect(&l.tls, FIREWALL);
    c.write_all(b"<134>five\n").unwrap();
    let mut answer = Vec::new();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let _ = c.read_to_end(&mut answer);
    assert!(answer.len() < 64, "no more than an alert");
    assert_eq!(l.stored("fw-1", 3).len(), 3);
}

/// One that never closes anything, or somebody at its address, cannot take
/// the connections of the others.
#[test]
fn the_connection_used_longest_ago_makes_room() {
    let dir = Dir::new();
    let l = listening(&dir);
    l.add("fw-1", &[FIREWALL]).unwrap();
    l.add("sw-1", &[SWITCH]).unwrap();
    let mut other = l.connect(SWITCH);
    other.write_all(b"<134>here\n").unwrap();
    assert_eq!(l.stored("sw-1", 1).len(), 1);
    let mut all: Vec<_> = (0..20).map(|_| l.connect(FIREWALL)).collect();
    // The first is used, so the second is the one to go.
    for (c, n) in all.iter_mut().zip(1..) {
        c.write_all(b"<134>x\n").unwrap();
        assert!(soon(|| l.lines("fw-1") == n));
    }
    all.first_mut().unwrap().write_all(b"<134>y\n").unwrap();
    assert!(soon(|| l.lines("fw-1") == 21));
    all.push(l.connect(FIREWALL));
    assert!(l.ends(all.get_mut(1).unwrap()));
    for at in [0, 2, 20] {
        all.get_mut(at).unwrap().write_all(b"<134>z\n").unwrap();
    }
    other.write_all(b"<134>still here\n").unwrap();
    assert!(soon(|| l.lines("fw-1") == 24 && l.lines("sw-1") == 2));
}

/// Whatever somebody at the address of a device sends, the next one is heard.
#[test]
fn nonsense_from_a_device_harms_nobody() {
    let dir = Dir::new();
    let l = listening(&dir);
    l.add("fw-1", &[FIREWALL]).unwrap();
    l.add("sw-1", &[SWITCH]).unwrap();
    let udp = UdpSocket::bind((FIREWALL, 0)).unwrap();
    let long = "x".repeat(60_000);
    let bad: [&[u8]; 8] = [
        b"",
        b"\n\0\r\n",
        b"<999999999999999999999>",
        b"\xff\xfe\x80\x00\x01",
        b"1048576 <",
        b"CEF:0|\\|\\|=|||||====",
        b"<134>1 - - - - - [x@1 a=\"",
        long.as_bytes(),
    ];
    for line in bad {
        udp.send_to(line, &l.syslog).unwrap();
        for to in [&l.syslog, &l.tls] {
            let mut c = connect(to, FIREWALL);
            let _ = c.write_all(line);
        }
    }
    // Half of a beginning of TLS, left open.
    let mut half = connect(&l.tls, FIREWALL);
    half.write_all(b"\x16\x03\x01\x02\x00\x01").unwrap();
    let sw = UdpSocket::bind((SWITCH, 0)).unwrap();
    sw.send_to(b"<134>fine", &l.syslog).unwrap();
    assert_eq!(l.stored("sw-1", 1), ["<134>fine"]);
    // What is cut says so, however it came.
    let most = 16 << 10;
    let mut long = Vec::new();
    soon(|| {
        long = l.hub.search("host.name=fw-1", 100);
        assert!(long.iter().all(|e| e.message.len() <= most));
        long.retain(|e| e.message.len() == most);
        long.len() == 2
    });
    assert_eq!(long.iter().map(|e| e.lost).collect::<Vec<_>>(), [1, 1]);
}

/// Nobody can hold a place among the connections by saying nothing where TLS
/// should begin.
#[test]
fn tls_has_ten_seconds_to_begin() {
    let dir = Dir::new();
    let l = listening(&dir);
    l.add("fw-1", &[FIREWALL]).unwrap();
    let mut half = connect(&l.tls, FIREWALL);
    half.write_all(b"\x16\x03\x01\x02\x00\x01").unwrap();
    half.set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let start = Instant::now();
    assert_eq!(read(&mut half, &mut [0; 64]).unwrap(), 0);
    let took = start.elapsed().as_secs();
    assert!((9..20).contains(&took), "{took} s");
}

/// What came is stored before the hub ends, and a device that says nothing
/// does not keep it from ending.
#[test]
fn the_hub_stops_with_connections_open_and_loses_no_line() {
    let dir = Dir::new();
    let l = listening(&dir);
    l.add("fw-1", &[FIREWALL]).unwrap();
    let mut c = l.connect(FIREWALL);
    let s = Secret::open(&l, FIREWALL);
    for i in 0..1000 {
        c.write_all(format!("<134>line {i}\n").as_bytes()).unwrap();
    }
    assert!(soon(|| l.lines("fw-1") == 1000));
    let start = Instant::now();
    assert!(l.hub.stop(Duration::from_secs(8)));
    assert!(start.elapsed() < Duration::from_secs(2));
    drop((l, s));
    // The devices are there again too.
    let l = listening(&dir);
    assert_eq!(l.stored("fw-1", 500).len(), 500);
    let d = l.list().devices.first().unwrap().clone();
    assert_eq!((d.lines, d.state), (0, DeviceState::NotSeen));
    let count = l.hub.status().events_stored;
    assert!(count >= 1000, "{count}");
}

/// Or the events of two could not be told apart.
#[test]
fn an_agent_and_a_device_never_have_one_name() {
    let dir = Dir::new();
    let l = listening(&dir);
    let e = l.add("web-01", &[FIREWALL]).unwrap_err();
    assert!(e.contains("there is an agent called web-01 already"), "{e}");
    l.add("fw-1", &[FIREWALL]).unwrap();
    let agent = |name: &str| {
        let req = pb::AddAgentRequest { name: name.into() };
        let path = "/wardeon.v1.AgentService/AddAgent";
        l.hub
            .call::<pb::AddAgentResponse>(path, &req.encode_to_vec())
    };
    let e = agent("fw-1").unwrap_err();
    assert!(e.contains("there is a device called fw-1 already"), "{e}");
    let settings =
        Settings::read(|n| (n == "WARDEON_HUB_DATA").then(|| dir.path().display().to_string()));
    let (mut out, mut none) = (Vec::new(), std::io::empty());
    let args = ["agent", "add", "fw-1"];
    let e = crate::command(
        &args,
        &settings.unwrap(),
        &mut none,
        &mut out,
        &mut Vec::new(),
    );
    let e = e.unwrap_err().to_string();
    assert!(e.contains("there is a device called fw-1 already"), "{e}");
    l.remove("fw-1").unwrap();
    agent("fw-1").unwrap();
}

#[test]
fn what_is_changed_is_recorded_with_what_it_was() {
    let dir = Dir::new();
    let l = listening(&dir);
    l.add("fw-1", &[FIREWALL, "10.1.0.0/16"]).unwrap();
    let change = |d: pb::DeviceSettings| {
        let req = pb::ChangeDeviceRequest { device: Some(d) };
        l.hub
            .call::<pb::ChangeDeviceResponse>(CHANGE, &req.encode_to_vec())
    };
    change(device("fw-1", &["10.2.0.1"], 90)).unwrap();
    let e = change(device("fw-2", &["10.2.0.1"], 90)).unwrap_err();
    assert!(e.contains("there is no device called fw-2"), "{e}");
    let e = change(device("fw-1", &["10.2.0.1"], 4)).unwrap_err();
    assert!(e.contains("missed after 5 minutes to 30 days"), "{e}");
    l.remove("fw-1").unwrap();
    let e = l.remove("fw-1").unwrap_err();
    assert!(e.contains("there is no device called fw-1"), "{e}");
    for (action, want) in [
        (
            "device-added",
            "added the device fw-1, which sends from 127.0.0.2, 10.1.0.0/16 and is never missed",
        ),
        (
            "device-changed",
            "changed the device fw-1: it sends from 10.2.0.1 and is missed after 90 minutes, \
             before from 127.0.0.2, 10.1.0.0/16 and never missed",
        ),
        (
            "device-removed",
            "removed the device fw-1, which sent from 10.2.0.1",
        ),
    ] {
        let said = l.hub.deeds(action);
        let (said, done) = said.first().unwrap();
        assert!(said.contains(want) && done == "success", "{said}");
    }
}

/// A packet of version 5 that says `from` sent one packet to a port of `to`.
fn knocks(from: [u8; 4], to: [u8; 4], port: u8) -> Vec<u8> {
    let parts: [&[u8]; 9] = [
        &[0, 5, 0, 1],
        &[0; 20],
        &from,
        &to,
        &[0; 8],
        // Packets and bytes, and two times.
        &[0, 0, 0, 1, 0, 0, 0, 40],
        &[0; 8],
        // The ports, and SYN over TCP.
        &[200, 0, 0, port, 0, 2, 6],
        &[0; 9],
    ];
    parts.concat()
}

/// What a switch tells of a computer that searches the network, with nothing
/// but NetFlow to go by.
#[test]
fn what_passes_through_a_switch_raises_an_alert() {
    let dir = Dir::new();
    let netflow = free_address();
    let hub = Running::with(&dir, |n| {
        (n == "WARDEON_HUB_NETFLOW").then(|| netflow.clone())
    });
    let (syslog, tls) = Default::default();
    let l = Listening {
        hub,
        syslog,
        tls,
        netflow,
    };
    l.add("sw-1", &[SWITCH]).unwrap();
    let s = UdpSocket::bind((SWITCH, 0)).unwrap();
    for n in 1..=40 {
        let p = knocks([10, 0, 0, 5], [10, 0, 1, n], 22);
        s.send_to(&p, &l.netflow).unwrap();
    }
    let all = l.stored("sw-1", 40);
    assert_eq!(all.len(), 40);
    let first = all.first().unwrap();
    assert_eq!(first, "10.0.0.5 to 10.0.1.1 port 22 tcp, 40 bytes");
    let mut alerts = Vec::new();
    soon(|| {
        alerts = l.hub.alerts();
        !alerts.is_empty()
    });
    let about: Vec<_> = alerts.iter().flat_map(|a| &a.about).collect();
    assert!(about.iter().any(|f| f.value == "10.0.0.5"), "{alerts:?}");
    let told = l.list();
    let d = told.devices.first().unwrap();
    assert_eq!((d.lines, d.lost, &*d.kind), (40, 0, "NetFlow"));
    assert_eq!(d.over, [Way::Netflow]);
    assert_eq!((&*told.listen, &told.listen_netflow), ("", &l.netflow));
}

#[test]
fn a_hub_that_cannot_listen_says_where_and_does_not_start() {
    let taken = free_address();
    let _here = std::net::TcpListener::bind(&taken).unwrap();
    let _and = UdpSocket::bind(&taken).unwrap();
    for name in [
        "WARDEON_HUB_SYSLOG",
        "WARDEON_HUB_SYSLOG_TLS",
        "WARDEON_HUB_NETFLOW",
    ] {
        let dir = Dir::new();
        people(dir.path());
        let settings = Settings::read(|n| match n {
            "WARDEON_HUB_LISTEN" => Some(free_address()),
            "WARDEON_HUB_DATA" => Some(dir.path().display().to_string()),
            "WARDEON_HUB_SYSLOG_TLS_CERT" if name.ends_with("TLS") => Some(fixture("hub.pem")),
            "WARDEON_HUB_SYSLOG_TLS_KEY" if name.ends_with("TLS") => Some(fixture("hub.key")),
            _ if n == name => Some(taken.clone()),
            _ => None,
        });
        let e = crate::serve(settings.unwrap(), Shutdown::new()).unwrap_err();
        let e = e.to_string();
        assert!(
            e.contains(&taken) && e.contains(&format!("({name})")),
            "{e}"
        );
    }
    // And one that was not told to listens to nobody.
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let told: pb::ListDevicesResponse = hub.call(LIST, b"").unwrap();
    assert_eq!((&*told.listen, &*told.listen_tls), ("", ""));
    assert_eq!(told.listen_netflow, "");
}
